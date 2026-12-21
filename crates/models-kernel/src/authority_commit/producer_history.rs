use super::*;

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
        let raw = serde_json::to_value(&event.payload)?;
        let only_roster = raw
            .as_object()
            .is_some_and(|m| m.len() == 2 && m.contains_key("roster_delta"));
        let payload: CallStateServiceRoleProbe = serde_json::from_value(raw)?;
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
        let matches_role = if let Some(delta) = &payload.roster_delta {
            // The governor checks loss of eligibility and the original endpoint
            // generation under the roster lock. Replicas verify the signed shape.
            !assigned && only_roster && native_roster_leave(delta)
        } else if payload.focus.is_some() || payload.moderation_delta.is_some() {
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

fn native_roster_leave(value: &serde_json::Value) -> bool {
    #[derive(Deserialize)]
    #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
    enum NativeDelta {
        Leave {
            actor_id: ActorId,
            endpoint: arkret_wire::EndpointId,
            expected_commit_id: arkret_wire::StreamCommitId,
        },
    }
    match serde_json::from_value::<NativeDelta>(value.clone()) {
        Ok(NativeDelta::Leave {
            actor_id,
            endpoint: _endpoint,
            expected_commit_id: _commit,
        }) => actor_id.validate().is_ok(),
        Err(_) => false,
    }
}

#[test]
fn native_roster_leave_requires_exact_source_and_closed_delta() {
    let mut delta = serde_json::json!({
        "operation":"leave",
        "actor_id":ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:home.example".parse().unwrap())),
        "endpoint":{"kind":"device","device_id":"ak:device:0198ff00-0000-7000-8000-000000000001"},
        "expected_commit_id":arkret_wire::StreamCommitId::from_digest([9;32])
    });
    assert!(native_roster_leave(&delta));
    delta["endpoint"] = serde_json::json!({
        "kind": "agent_runtime", "verification_method": "did:web:agent.example#runtime"
    });
    assert!(native_roster_leave(&delta));
    delta["operation"] = serde_json::json!("join");
    assert!(!native_roster_leave(&delta));
    delta["operation"] = serde_json::json!("leave");
    delta["media"] = serde_json::json!({});
    assert!(!native_roster_leave(&delta));
    delta.as_object_mut().unwrap().remove("media");
    delta.as_object_mut().unwrap().remove("expected_commit_id");
    assert!(!native_roster_leave(&delta));
}
