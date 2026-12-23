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
            join_grant: None,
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
            || self.event_submission.mls_join_keypackage_grant.is_some()
        {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "committed replication must omit private approval_signatures".to_owned(),
            });
        }
        if self.join_grant.is_some()
            && !(event.kind == EventKind::MemberState
                && event.payload.get("membership").and_then(|v| v.as_str()) == Some("join")
                || matches!(
                    event.kind,
                    EventKind::InviteAccept | EventKind::RealmInviteLinkAccept
                ))
        {
            return Err(WireError::Protocol(
                "winning grant requires a membership admission".into(),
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
        if event.kind == EventKind::CallState
            && event.applet_id.is_none()
            && matches!(event.actual_signer(), ActorId::Service { .. })
            && event.payload.contains_key("roster_delta")
            && !matches!(
                self.producer_signer_fact,
                Some(HistoricalProducerSignerFact::CallService(_))
            )
        {
            return Err(WireError::Protocol(
                "governor roster removal requires its original call signer fact".into(),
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
pub enum CallFounderUnitKind {
    #[serde(rename = "call_founder_join_and_mls_genesis")]
    CallFounderJoinAndMlsGenesis,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallFounderSubmission {
    pub unit_kind: CallFounderUnitKind,
    pub events: [EventAdmissionSubmission; 2],
}

impl CallFounderSubmission {
    pub fn validate(&self) -> Result<()> {
        let [join, genesis] = &self.events;
        join.validate_initial_admission()?;
        genesis.validate_initial_admission()?;
        let invalid = || WireError::Protocol("invalid Call founder join or MLS genesis".into());
        let arkret_wire::ScopeRef::Call {
            parent_scope,
            call_id,
        } = &genesis.event.scope_ref
        else {
            return Err(invalid());
        };
        let body = &join.event.payload;
        let delta = body.get("roster_delta").ok_or_else(invalid)?;
        if join.event.kind != EventKind::CallState
            || genesis.event.kind != EventKind::MlsGenesis
            || join.event.scope_ref != **parent_scope
            || join.event.actor_id != genesis.event.actor_id
            || join.event.executed_by != genesis.event.executed_by
            || join
                .event
                .producer_proof
                .as_ref()
                .map(|p| &p.verification_method)
                != genesis
                    .event
                    .producer_proof
                    .as_ref()
                    .map(|p| &p.verification_method)
            || body.len() != 3
            || !body.contains_key("focus")
            || body.get("call_id").and_then(|id| id.as_str()) != Some(call_id.as_str())
            || delta.get("operation").and_then(|v| v.as_str()) != Some("join")
            || delta.pointer("/participant/actor_id")
                != Some(&serde_json::json!(join.event.actor_id))
            || join.mls_group_state_material.is_some()
        {
            return Err(invalid());
        }
        genesis
            .mls_group_state_material
            .as_ref()
            .ok_or_else(invalid)?
            .validate()?;
        let group: crate::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(serde_json::json!(genesis.event.payload))
                .map_err(|_| invalid())?;
        group.validate()?;
        if group.effective_scope() != &genesis.event.scope_ref {
            return Err(invalid());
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
        let method = first
            .event
            .producer_proof
            .as_ref()
            .map(|proof| &proof.verification_method);
        if first.event.actor_id.as_account_id().is_none() || method.is_none() {
            return Err(WireError::Protocol(
                "ordinary founding requires an account device".into(),
            ));
        }
        let mut strand_id = None;
        let mut default_set = false;
        for event in &self.events {
            event.validate()?;
            let submitted = &event.event;
            match submitted.kind {
                EventKind::StrandCreate => {
                    let object = submitted
                        .payload
                        .get("object")
                        .ok_or_else(|| WireError::Protocol("missing initial Strand".into()))?;
                    if object.get("metadata").is_some()
                        || object.get("encrypted_metadata").is_some()
                        || object["tracks"].get("discussion").is_none()
                        || object["tracks"]["discussion"]["enabled"] == false
                        || object["tracks"]["synthesis"]["primary"] == true
                    {
                        return Err(WireError::Protocol(
                            "invalid initial discussion Strand".into(),
                        ));
                    }
                    strand_id = Some(arkret_wire::StrandId::from_event_id(&submitted.event_id));
                }
                EventKind::RealmDefaultStrandSet => {
                    if strand_id.is_none()
                        || submitted
                            .payload
                            .get("strand_id")
                            .and_then(serde_json::Value::as_str)
                            != strand_id.as_ref().map(|id| id.as_str())
                        || submitted
                            .payload
                            .get("expected_default_strand_id")
                            .is_some()
                    {
                        return Err(WireError::Protocol(
                            "default must select the initial Strand".into(),
                        ));
                    }
                    default_set = true;
                }
                _ => {}
            }
            if submitted.executed_by.is_some()
                || submitted
                    .producer_proof
                    .as_ref()
                    .map(|proof| &proof.verification_method)
                    != method
                || event.event.stream_ref()? != first.event.stream_ref()?
                || event.event.actor_id != first.event.actor_id
            {
                return Err(WireError::Protocol(
                    "ordinary Realm bootstrap Events must bind one Realm and one initiating actor"
                        .to_owned(),
                ));
            }
        }
        if strand_id.is_some() != default_set {
            return Err(WireError::Protocol(
                "initial default Strand slots are indivisible".into(),
            ));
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
    let method = events[0]
        .event
        .producer_proof
        .as_ref()
        .map(|proof| &proof.verification_method);
    for (submission, kind) in events.iter().zip(expected) {
        submission.validate()?;
        if submission.event.actor_id != events[0].event.actor_id
            || submission
                .event
                .producer_proof
                .as_ref()
                .map(|proof| &proof.verification_method)
                != method
        {
            return Err(WireError::Protocol(
                "Direct founding requires one actor and verification method".into(),
            ));
        }
        if submission.event.kind != kind {
            return Err(WireError::Protocol(
                "Direct Conversation founding Events must be realm.create, member.state, member.state, strand.create"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationEvidence {
    pub mls_join_timeout_compensation: arkret_wire::MlsJoinTimeoutCompensation,
}

impl MembershipCompensationEvidence {
    pub fn validate(&self) -> Result<()> {
        self.mls_join_timeout_compensation.validate_shape()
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
        self.membership_compensation_evidence.validate()?;

        let event = &self.event_submission.event;
        // The executor signs this distinct Event after expiry. The private
        // opening commits its full envelope, including that producer proof.
        event.verify_event_id_matches_content_with_digest_suite(
            event.event_id.digest_suite_code().digest_suite(),
        )?;
        if event.kind != EventKind::MemberState
            || !matches!(event.executed_by, Some(ActorId::Service { .. }))
            || event.actor_id.as_account_id().is_none()
            || event.authorization_ref.as_ref().map(|r| r.as_str())
                != Some(arkret_wire::AuthoritySourceId::MLS_JOIN_TIMEOUT_COMPENSATION_V1)
            || event.producer_proof.is_none()
            || !event.payload.contains_key("member_actor_id")
            || event.scope_ref.as_realm_scope().is_none()
            || event.payload.get("member_actor_id") != Some(&serde_json::to_value(&event.actor_id)?)
            || event
                .payload
                .get("membership")
                .and_then(|value| value.as_str())
                != Some("leave")
        {
            return Err(WireError::Protocol(
                "compensation must execute the reserved self leave".into(),
            ));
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
    CallFounder(CallFounderSubmission),
    Event(EventAdmissionSubmission),
    MlsCommit(MlsCommitSubmission),
    OrdinaryRealmBootstrap(OrdinaryRealmBootstrapUnitSubmission),
    DirectConversationFounding(DirectConversationFoundingUnitSubmission),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SelfAuthoritySubmitHttpBody {
    CallFounder(Box<CallFounderSubmission>),
    Event(Box<EventAdmissionSubmission>),
    MlsCommit(Box<arkret_wire::MlsCommitHttpBody>),
    OrdinaryRealmBootstrap(Box<OrdinaryRealmBootstrapHttpBody>),
    DirectConversationFounding(Box<DirectConversationFoundingHttpBody>),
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
            Self::CallFounder(v) => SelfAuthoritySubmitHttpBody::CallFounder(Box::new(v.clone())),
            Self::Event(v) => SelfAuthoritySubmitHttpBody::Event(Box::new(v.clone())),
            Self::MlsCommit(v) => SelfAuthoritySubmitHttpBody::MlsCommit(Box::new(v.http_body())),
            Self::OrdinaryRealmBootstrap(v) => {
                SelfAuthoritySubmitHttpBody::OrdinaryRealmBootstrap(Box::new(v.http_body()))
            }
            Self::DirectConversationFounding(v) => {
                SelfAuthoritySubmitHttpBody::DirectConversationFounding(Box::new(v.http_body()))
            }
        }
    }
}

impl SelfAuthoritySubmitHttpBody {
    pub fn into_submission(self, key: Option<UuidV7>) -> Result<SelfAuthoritySubmitRequestBody> {
        let request = match self {
            Self::CallFounder(v) if key.is_none() => {
                SelfAuthoritySubmitRequestBody::CallFounder(*v)
            }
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
                value.validate_initial_admission()?;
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
            Self::CallFounder(value) => value.validate(),
            Self::OrdinaryRealmBootstrap(value) => value.validate(),
            Self::DirectConversationFounding(value) => value.validate(),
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
    /// Authenticated lineage origin for session-based forwarding. Absence
    /// alone does not establish a sessionless authentication branch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub session_anchor_at: Option<arkret_canonical::Timestamp>,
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
