use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallFounderOutcome {
    pub unit_kind: CallFounderUnitKind,
    pub status: AggregateAcceptanceStatus,
    pub commits: [StreamCommit; 2],
}

impl CallFounderOutcome {
    pub fn validate(&self) -> Result<()> {
        let [first, second] = &self.commits;
        first.validate_shape()?;
        second.validate_shape()?;
        if first.stream_ref != second.stream_ref
            || first.stream_position.checked_add(1) != Some(second.stream_position)
            || second.previous_commit_ref.as_ref() != Some(&first.commit_id)
        {
            return Err(WireError::Protocol(
                "Call founder commits must form one consecutive chain".into(),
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
    CallFounder(CallFounderOutcome),
    Ordinary(arkret_wire::AuthoritySubmitResponseBody),
    OrdinaryRealmBootstrap(OrdinaryRealmBootstrapAcceptanceOutcome),
    DirectConversationFounding(DirectConversationFoundingAcceptanceOutcome),
}

impl SelfAuthoritySubmitResponseBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::CallFounder(value) => value.validate(),
            Self::Ordinary(value) => value.validate_shape(),
            Self::OrdinaryRealmBootstrap(value) => value.validate(),
            Self::DirectConversationFounding(value) => value.validate(),
        }
    }

    pub fn validate_for_request(&self, request: &SelfAuthoritySubmitRequestBody) -> Result<()> {
        request.validate()?;
        self.validate()?;
        if let (SelfAuthoritySubmitRequestBody::CallFounder(unit), Self::CallFounder(outcome)) =
            (request, self)
        {
            for (submission, commit) in unit.events.iter().zip(&outcome.commits) {
                arkret_wire::CommittedEventFullView {
                    event: submission.event.clone(),
                    commit: commit.clone(),
                }
                .validate_shape()?;
            }
            return Ok(());
        }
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
    pub missing_dependencies: Option<Vec<DirectConversationFoundingMissingDependency>>,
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

pub fn validate_missing_dependencies(
    items: &[DirectConversationFoundingMissingDependency],
) -> Result<()> {
    if items.is_empty() || items.len() > 16 || !items.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(WireError::Protocol(
            "missing_dependencies must contain 1..=16 canonical sorted unique entries".to_owned(),
        ));
    }
    Ok(())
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
    pub missing_dependencies: Vec<DirectConversationFoundingMissingDependency>,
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
        validate_missing_dependencies(&self.missing_dependencies)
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
