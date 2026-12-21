use super::*;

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
            claim_issuer_resolution: None,
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            session_anchor_at: None,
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
            claim_issuer_resolution: None,
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            session_anchor_at: None,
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
            claim_issuer_resolution: None,
            endpoint_auth_bundles: Vec::new(),
            service_resolutions,
            branch: AuthorityForwardBranch::AuthorityForward,
            session_anchor_at: None,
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
        if self.event_submission.post_join_claim_attestation.is_some()
            != self.claim_issuer_resolution.is_some()
        {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::SchemaViolation,
                message: "only post-join escrow requires a dedicated claim issuer resolution"
                    .into(),
            });
        }
        if let Some(issuer) = self.claim_issuer_resolution.as_deref() {
            // This private supplement names a previously committed Event. H is
            // the claiming Station, not necessarily the original author's C.
            // G must look up J and its original device signer before custody.
            let target = self
                .event_submission
                .post_join_claim_attestation
                .as_deref()
                .and_then(|claim| claim.actor_id.as_account_id());
            if target.is_none_or(|account| account.station_id != issuer.service_id)
                || issuer.service_kind != "station"
                || !self.service_resolutions.is_empty()
                || self.producer_device_evidence.is_some()
                || self.producer_agent_evidence.is_some()
                || self.successor_device_evidence.is_some()
                || self.content_backup_sources.is_some()
                || !self.endpoint_auth_bundles.is_empty()
                || self.mls_group_state_material.is_some()
            {
                return Err(WireError::ProtocolCode {
                    code: ErrorCode::SchemaViolation,
                    message: "invalid private escrow issuer or first-admission evidence".into(),
                });
            }
            return Ok(());
        }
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
    /// Authenticated lineage origin for session-based forwarding. Absence
    /// alone does not establish a sessionless authentication branch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub session_anchor_at: Option<arkret_canonical::Timestamp>,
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
    /// Authenticated lineage origin for session-based forwarding. Absence
    /// alone does not establish a sessionless authentication branch.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub session_anchor_at: Option<arkret_canonical::Timestamp>,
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
            session_anchor_at: self.session_anchor_at,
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
            session_anchor_at: self.session_anchor_at,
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
            session_anchor_at: None,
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
            session_anchor_at: None,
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
