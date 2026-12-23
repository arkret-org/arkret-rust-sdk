//! Realm authority contracts within the authority commit wire domain.

use super::*;

impl RealmAuthorityHandoff {
    pub fn validate_shape(&self) -> Result<()> {
        if Hash::new(&self.private_state_digest).is_err()
            || !self.private_state_digest.starts_with("sha256:")
        {
            return Err(WireError::Protocol(
                "handoff private_state_digest requires fixed SHA256".into(),
            ));
        }
        if self.from_generation.checked_add(1) != Some(self.to_generation) {
            return Err(WireError::Protocol(
                "authority handoff generations must be consecutive".to_owned(),
            ));
        }
        if detached_signature_service_id(&self.old_authority_signature)? != self.from_service_id
            || detached_signature_service_id(&self.new_authority_acceptance_signature)?
                != self.to_service_id
        {
            return Err(WireError::Protocol(
                "authority handoff signatures do not belong to the declared services".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Extract the signature method controller's Service ID; this does not verify its authority or
/// signature.
pub fn detached_signature_service_id(signature: &DetachedObjectSignature) -> Result<DidCoreId> {
    let controller = signature
        .verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol(
                "authority signature verification_method needs a fragment".to_owned(),
            )
        })?;
    Ok(crate::project_did_to_core_id(&Did::new(
        controller.to_owned(),
    )?)?)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuthorityTransition {
    pub change_event: Event,
    pub change_commit: StreamCommit,
    pub handoff: RealmAuthorityHandoff,
}

impl RealmAuthorityTransition {
    pub fn validate_shape(&self) -> Result<()> {
        self.change_commit.validate_shape()?;
        self.handoff.validate_shape()?;
        if self.change_event.realm_id().as_ref() != Some(&self.handoff.realm_id)
            || self.change_commit.stream_ref
                != (StreamRef::Realm {
                    realm_id: self.handoff.realm_id.clone(),
                })
            || self.change_commit.event_ref != self.change_event.event_id
            || self.handoff.change_event_ref != self.change_event.event_id
            || self.handoff.change_commit_id != self.change_commit.commit_id
            || self.change_commit.governance_generation != self.handoff.from_generation
        {
            return Err(WireError::Protocol(
                "authority transition change Event, StreamCommit, and handoff disagree".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuthorityCurrentAssertion {
    pub realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub current_generation: u64,
    pub current_service_id: DidCoreId,
    #[serde(
        rename = "last_handoff_id",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable"
    )]
    pub last_handoff_ref: Option<RealmAuthorityHandoffId>,
    pub realm_stream_head: CommitStreamHead,
    pub nonce: Base64UrlString,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub signature: DetachedObjectSignature,
}

impl RealmAuthorityCurrentAssertion {
    /// Absolute time checks. Online callers separately enforce their one-shot request budget.
    pub fn is_fresh_at(&self, now: Timestamp) -> bool {
        arkret_identifiers::ProtocolTimeToleranceScenario::RealmCurrentAssertion.accepts_window(
            self.signature.created_at,
            self.expires_at,
            now,
        )
    }

    pub fn validate_shape(&self) -> Result<()> {
        if !arkret_identifiers::ProtocolTimeToleranceScenario::RealmCurrentAssertion
            .accepts_lifetime(self.signature.created_at, self.expires_at)
        {
            return Err(WireError::Protocol(
                "invalid current authority assertion lifetime".into(),
            ));
        }
        let nonce_len = self.nonce.as_str().len();
        if self.realm_stream_head.stream_ref
            != (StreamRef::Realm {
                realm_id: self.realm_id.clone(),
            })
            || !(22..=128).contains(&nonce_len)
        {
            return Err(WireError::Protocol(
                "current authority assertion has an invalid Realm stream or signature context"
                    .to_owned(),
            ));
        }
        if detached_signature_service_id(&self.signature)? != self.current_service_id {
            return Err(WireError::Protocol(
                "current authority assertion signature does not belong to current_service_id"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuthorityBundle {
    pub realm_id: RealmId,
    pub genesis_event: Event,
    pub genesis_commit: StreamCommit,
    /// The original Organization Genesis producer fact. The identity verifier
    /// establishes native authority and the accepted first governor.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_signer_fact: Option<OrganizationGenesisSignerFact>,
    pub authority_transitions: Vec<RealmAuthorityTransition>,
    pub current_route_record: crate::AuthenticatedServiceResolution,
    pub current_assertion: RealmAuthorityCurrentAssertion,
}

/// A restriction derived from the immutable genesis original, not an authority
/// grant. Callers must independently verify the native admission and its complete
/// accepted closure before using a non-Human branch to permit an operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisGovernance {
    Human(AccountId),
    Organization,
    Agent(AccountId),
    Collaboration,
    DirectConversation(DidCoreId),
    Sidecar(AccountId),
}

impl GenesisGovernance {
    pub fn from_genesis(event: &Event) -> Result<Self> {
        if event.kind != crate::EventKind::RealmCreate {
            return Err(WireError::Protocol(
                "governance requires the original Realm genesis".into(),
            ));
        }
        let payload = serde_json::to_value(&event.payload)?;
        let purpose = payload.pointer("/object/purpose").and_then(Value::as_str);
        let executor_pair = (
            event.executed_by.is_some(),
            event.authorization_ref.is_some(),
        );
        match (purpose, executor_pair) {
            (Some("principal_control"), (false, false)) => {
                let account = event.actor_id.as_account_id().ok_or_else(|| {
                    WireError::Protocol(
                        "Human registration genesis requires a complete Account actor".into(),
                    )
                })?;
                if payload
                    .pointer("/object/governance_station_id")
                    .and_then(Value::as_str)
                    != Some(account.station_id.as_str())
                {
                    return Err(WireError::Protocol("failed_precondition: Human PCR genesis governor differs from its account Station".into()));
                }
                Ok(Self::Human(account.clone()))
            }
            (Some("principal_control"), (true, true)) => Ok(Self::Organization),
            (Some("agent_control"), (true, true)) => {
                let account = event.actor_id.as_account_id().ok_or_else(|| {
                    WireError::Protocol(
                        "failed_precondition: Agent PCR requires a complete Account actor".into(),
                    )
                })?;
                let controller = event
                    .executed_by
                    .as_ref()
                    .and_then(ActorId::as_account_id)
                    .ok_or_else(|| {
                        WireError::Protocol(
                            "failed_precondition: Agent PCR requires a complete controller Account"
                                .into(),
                        )
                    })?;
                if account.principal_id == controller.principal_id
                    || account.station_id != controller.station_id
                    || payload
                        .pointer("/object/governance_station_id")
                        .and_then(Value::as_str)
                        != Some(account.station_id.as_str())
                {
                    return Err(WireError::Protocol("failed_precondition: Agent PCR genesis and controller must share the original account Station".into()));
                }
                Ok(Self::Agent(account.clone()))
            }
            (Some("sidecar"), (false, false)) => {
                let account = event.actor_id.as_account_id().ok_or_else(|| {
                    WireError::Protocol("Sidecar genesis requires the owner Account".into())
                })?;
                if event.scope_ref != ScopeRef::RealmGenesis
                    || payload
                        .pointer("/object/governance_station_id")
                        .and_then(Value::as_str)
                        != Some(account.station_id.as_str())
                    || payload.get("birth_anchor_assertion").is_some()
                {
                    return Err(WireError::Protocol(
                        "Sidecar genesis requires its owner's home Station and no birth anchor"
                            .into(),
                    ));
                }
                Ok(Self::Sidecar(account.clone()))
            }
            (Some("collaboration"), _) => Ok(Self::Collaboration),
            (Some("direct_conversation"), _) => {
                let station = payload
                    .pointer("/object/governance_station_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        WireError::Protocol(
                            "failed_precondition: Direct genesis has no governing Station".into(),
                        )
                    })?;
                Ok(Self::DirectConversation(DidCoreId::new(station)?))
            }
            _ => Err(WireError::Protocol(
                "failed_precondition: Realm genesis governance provenance is unresolved".into(),
            )),
        }
    }

    pub fn is_human(&self) -> bool {
        matches!(self, Self::Human(_))
    }

    pub fn is_principal_control(&self) -> bool {
        matches!(self, Self::Human(_) | Self::Organization | Self::Agent(_))
    }

    pub fn validate_current(&self, service: &DidCoreId, generation: u64) -> Result<()> {
        if let Self::Sidecar(owner) = self
            && (service != &owner.station_id || generation != 0)
        {
            return Err(WireError::Protocol(
                "Sidecar governance is fixed to the owner's home Station at tenure zero".into(),
            ));
        }
        if let Self::Human(account) = self
            && (service != &account.station_id || generation != 0)
        {
            return Err(WireError::Protocol(
                "failed_precondition: Human PCR remains at its account Station and initial tenure"
                    .into(),
            ));
        }
        if let Self::DirectConversation(station) = self
            && (service != station || generation != 0)
        {
            return Err(WireError::Protocol(
                "failed_precondition: Direct Conversation remains at its genesis Station and initial tenure".into(),
            ));
        }
        if let Self::Agent(account) = self
            && (service != &account.station_id || generation != 0)
        {
            return Err(WireError::Protocol(
                "failed_precondition: Agent PCR remains at its account Station and initial tenure"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn require_transferable(&self) -> Result<()> {
        if matches!(self, Self::Sidecar(_)) {
            return Err(WireError::Protocol(
                "Sidecar governance cannot transfer".into(),
            ));
        }
        if self.is_human() {
            return Err(WireError::Protocol(
                "failed_precondition: Human PCR cannot independently transfer governance".into(),
            ));
        }
        if matches!(self, Self::DirectConversation(_)) {
            return Err(WireError::Protocol(
                "failed_precondition: Direct Conversation governance cannot transfer".into(),
            ));
        }
        if matches!(self, Self::Agent(_)) {
            return Err(WireError::Protocol(
                "failed_precondition: Agent PCR cannot independently transfer governance".into(),
            ));
        }
        Ok(())
    }
}

impl RealmAuthorityBundle {
    /// Validate the closed public handoff chain and the nonce-bound current
    /// assertion shape. Cryptographic verification and freshness are caller
    /// responsibilities and must fail closed.
    pub fn validate_shape(&self) -> Result<()> {
        if self.genesis_event.scope_ref != ScopeRef::RealmGenesis
            || RealmId::from_event_id(&self.genesis_event.event_id) != self.realm_id
        {
            return Err(WireError::Protocol(
                "genesis original does not derive this Realm".into(),
            ));
        }
        let governance = GenesisGovernance::from_genesis(&self.genesis_event)?;
        // The registered candidate selector controls presence, not authority.
        // Native Org intent and producer evidence are checked by identity.
        if matches!(governance, GenesisGovernance::Organization)
            != self.producer_signer_fact.is_some()
        {
            return Err(WireError::Protocol(
                "only an Org bundle carries its one original Genesis fact".into(),
            ));
        }
        governance.validate_current(
            &self.current_assertion.current_service_id,
            self.current_assertion.current_generation,
        )?;
        if !self.authority_transitions.is_empty() {
            governance.require_transferable()?;
        }
        self.genesis_commit.validate_shape()?;
        self.current_assertion.validate_shape()?;
        if self.genesis_event.realm_id().as_ref() != Some(&self.realm_id)
            || self.genesis_commit.stream_ref
                != (StreamRef::Realm {
                    realm_id: self.realm_id.clone(),
                })
            || self.genesis_commit.stream_position != 0
            || self.genesis_commit.event_ref != self.genesis_event.event_id
            || self.genesis_commit.governance_generation != 0
            || self.genesis_commit.authority_ref
                != StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    self.genesis_event.event_id.clone(),
                )
            || self.current_assertion.realm_stream_head.stream_ref
                != (StreamRef::Realm {
                    realm_id: self.realm_id.clone(),
                })
        {
            return Err(WireError::Protocol(
                "authority bundle genesis, current head, or assertion binding mismatch".to_owned(),
            ));
        }

        let mut expected_generation = 0;
        let mut expected_service = Some(detached_signature_service_id(
            &self.genesis_commit.signature,
        )?);
        let mut last_handoff = None;
        for transition in &self.authority_transitions {
            transition.validate_shape()?;
            if transition.handoff.realm_id != self.realm_id
                || transition.handoff.from_generation != expected_generation
                || expected_service.as_ref() != Some(&transition.handoff.from_service_id)
            {
                return Err(WireError::Protocol(
                    "authority bundle handoff chain is not contiguous".to_owned(),
                ));
            }
            expected_generation = transition.handoff.to_generation;
            expected_service = Some(transition.handoff.to_service_id.clone());
            last_handoff = Some(transition.handoff.handoff_id.clone());
        }
        if self.current_assertion.current_generation != expected_generation
            || expected_service.as_ref() != Some(&self.current_assertion.current_service_id)
            || self.current_assertion.last_handoff_ref != last_handoff
        {
            return Err(WireError::Protocol(
                "authority bundle current authority does not match its handoff chain".to_owned(),
            ));
        }
        Ok(())
    }

    /// Bind the public chain to the caller's nonce and an online freshness
    /// check. A cached valid prefix is not evidence that no later handoff
    /// exists, so expiry and the issuance guard apply independently.
    pub fn validate_for_request(
        &self,
        request: &RealmAuthorityBundleRequestBody,
        now: Timestamp,
    ) -> Result<()> {
        request.validate()?;
        self.validate_shape()?;
        if self.realm_id != request.realm_id
            || self.current_assertion.nonce != request.nonce
            || !self.current_assertion.is_fresh_at(now)
        {
            return Err(WireError::Protocol(
                "authority bundle does not satisfy the requested Realm, nonce, or freshness"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}
