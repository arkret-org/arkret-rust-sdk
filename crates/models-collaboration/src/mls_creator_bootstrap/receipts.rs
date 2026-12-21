use super::*;

impl MlsCreatorBootstrapReadyReceipt {
    pub fn new(record: &MlsCreatorBootstrapRecord, ready_commit_position: u64) -> Result<Self> {
        let accepted = record
            .accepted_genesis()
            .ok_or_else(|| WireError::Protocol("creator readiness lost exact acceptance".into()))?;
        let artifacts = record.artifacts().ok_or_else(|| {
            WireError::Protocol("creator readiness lost installed artifacts".into())
        })?;
        let value = Self {
            owner_actor_id: record.intent().owner_actor_id().clone(),
            effective_scope: record.intent().effective_scope().clone(),
            operation: MlsCreatorBootstrapOperation::MlsGenesis,
            accepted_genesis_event_id: accepted.accepted().event.event_id.clone(),
            accepted_genesis_digest: accepted.accepted_bytes_digest().clone(),
            immutable_genesis_binding: record
                .intent()
                .proposal()
                .proposed_group_genesis_binding()
                .clone(),
            accepted_artifact_ref: artifacts.accepted_artifact_ref().clone(),
            ready_commit_position,
        };
        value.validate_binding(record)?;
        Ok(value)
    }
    pub fn validate_binding(&self, record: &MlsCreatorBootstrapRecord) -> Result<()> {
        let accepted = record
            .accepted_genesis()
            .ok_or_else(|| WireError::Protocol("creator readiness lost acceptance".into()))?;
        let artifacts = record
            .artifacts()
            .ok_or_else(|| WireError::Protocol("creator readiness lost artifacts".into()))?;
        artifacts.validate_binding(record)?;
        if &self.owner_actor_id != record.intent().owner_actor_id()
            || &self.effective_scope != record.intent().effective_scope()
            || self.accepted_genesis_event_id != accepted.accepted().event.event_id
            || self.accepted_genesis_digest != *accepted.accepted_bytes_digest()
            || &self.immutable_genesis_binding
                != record.intent().proposal().proposed_group_genesis_binding()
            || &self.accepted_artifact_ref != artifacts.accepted_artifact_ref()
            || self.ready_commit_position == 0
        {
            return Err(WireError::Protocol(
                "creator readiness receipt changed its winning epoch or commit position".into(),
            ));
        }
        Ok(())
    }
    pub fn effective_scope(&self) -> &ScopeRef {
        &self.effective_scope
    }
    pub fn accepted_genesis_event_id(&self) -> &EventId {
        &self.accepted_genesis_event_id
    }
    pub fn ready_commit_position(&self) -> u64 {
        self.ready_commit_position
    }
}

/// An independently authenticated exact absence decision. Hosts verify the
/// current authority and snapshot signatures before constructing this carrier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapVerifiedAbsence {
    pub(super) accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
    #[serde(
        serialize_with = "arkret_wire::stored_snapshot::serialize",
        deserialize_with = "restore_boxed_snapshot"
    )]
    pub(super) current_snapshot: Box<arkret_wire::RealmStateSnapshot>,
}

impl MlsCreatorBootstrapVerifiedAbsence {
    pub fn new(
        intent: &MlsCreatorBootstrapIntent,
        accepted_create: MlsCreatorBootstrapAcceptedCreate,
        current_snapshot: arkret_wire::RealmStateSnapshot,
    ) -> Result<Self> {
        let value = Self {
            accepted_create: Box::new(accepted_create),
            current_snapshot: Box::new(current_snapshot),
        };
        value.validate_binding(intent)?;
        Ok(value)
    }
    pub fn validate_binding(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        self.accepted_create.validate_binding(intent)?;
        validate_creator_genesis_absence_snapshot(
            intent,
            &self.accepted_create,
            &self.current_snapshot,
        )
    }
    pub fn accepted_create(&self) -> &MlsCreatorBootstrapAcceptedCreate {
        &self.accepted_create
    }
    pub fn current_snapshot(&self) -> &arkret_wire::RealmStateSnapshot {
        &self.current_snapshot
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlsCreatorBootstrapRejectionStage {
    AuthoritySubmit,
}

/// The terminal diagnostic doubles as the closed-attempt tombstone. It keeps
/// the original reason rather than a UI error or a locally synthesized refusal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapRejection {
    pub(super) intent: MlsCreatorBootstrapIntent,
    pub(super) event_id: EventId,
    pub(super) canonical_bytes_digest: arkret_wire::Hash,
    pub(super) signed_genesis: Box<arkret_wire::AuthoredEvent>,
    pub(super) reason_code: String,
    pub(super) stage: MlsCreatorBootstrapRejectionStage,
    pub(super) last_verified: MlsCreatorBootstrapVerifiedAbsence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) authority_problem: Option<Box<arkret_wire::Problem>>,
}

impl MlsCreatorBootstrapRejection {
    pub fn new(
        record: &MlsCreatorBootstrapRecord,
        reason_code: String,
        last_verified: MlsCreatorBootstrapVerifiedAbsence,
    ) -> Result<Self> {
        let queued = record.queued_genesis().ok_or_else(|| {
            WireError::Protocol("creator rejection requires the exact signed original".into())
        })?;
        let value = Self {
            intent: record.intent().clone(),
            event_id: queued.signed_genesis().event_id().clone(),
            canonical_bytes_digest: queued.canonical_bytes_digest.clone(),
            signed_genesis: Box::new(queued.signed_genesis().clone()),
            reason_code,
            stage: MlsCreatorBootstrapRejectionStage::AuthoritySubmit,
            last_verified,
            authority_problem: None,
        };
        value.validate_original(record)?;
        Ok(value)
    }
    /// Only a definite Event-admission refusal closes this attempt. Session,
    /// availability, routing and HTTP precondition failures do not qualify.
    pub fn terminal_problem_reason(problem: &arkret_wire::Problem) -> Option<&str> {
        let admitted = matches!(
            problem.code(),
            "capability_denied"
                | "device_revoked"
                | "device_revocation_pending"
                | "device_generation_fenced"
                | "device_unauthorized"
                | "signature_invalid"
                | "schema_violation"
                | "digest_mismatch"
                | "event_id_digest_mismatch"
                | "duplicate_conflict"
                | "failed_precondition"
                | "unsupported_event_kind"
        );
        if !admitted || !matches!(problem.status, 400 | 403 | 409 | 422) {
            return None;
        }
        Some(
            problem
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                .filter(|reason| arkret_wire::ReasonCode::is_registered(reason))
                .unwrap_or_else(|| problem.code()),
        )
    }
    pub fn from_problem(
        record: &MlsCreatorBootstrapRecord,
        problem: arkret_wire::Problem,
        last_verified: MlsCreatorBootstrapVerifiedAbsence,
    ) -> Result<Self> {
        let reason = Self::terminal_problem_reason(&problem).ok_or_else(|| {
            WireError::Protocol("authority Problem is not a definite Genesis rejection".into())
        })?;
        let mut value = Self::new(record, reason.to_owned(), last_verified)?;
        value.authority_problem = Some(Box::new(problem));
        value.validate_original(record)?;
        Ok(value)
    }
    pub fn authority_problem(&self) -> Option<&arkret_wire::Problem> {
        self.authority_problem.as_deref()
    }
    pub(super) fn validate_tombstone(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        self.last_verified.validate_binding(intent)?;
        self.signed_genesis.verify_identity()?;
        let event = self.signed_genesis.event();
        event.validate_proof_bindings_with_digest_suite(self.signed_genesis.digest_suite())?;
        if self.signed_genesis.event_id() != &self.event_id
            || event.kind != EventKind::MlsGenesis
            || &event.actor_id != intent.owner_actor_id()
            || &event.scope_ref != intent.effective_scope()
            || event
                .producer_proof
                .as_ref()
                .is_none_or(|proof| &proof.verification_method != intent.creator_signer_method())
            || self.canonical_bytes_digest.as_str()
                != arkret_canonical::canonical::digest(
                    self.signed_genesis.digest_suite(),
                    &arkret_canonical::canonical_json_bytes(event)?,
                )
        {
            return Err(WireError::Protocol(
                "creator rejection changed its original signed evidence".into(),
            ));
        }
        if self.authority_problem.as_deref().is_some_and(|problem| {
            Self::terminal_problem_reason(problem) != Some(self.reason_code.as_str())
        }) {
            return Err(WireError::Protocol(
                "creator rejection changed its authority Problem".into(),
            ));
        }
        if &self.intent != intent
            || self.reason_code.is_empty()
            || self.canonical_bytes_digest.digest_suite()?
                != self.last_verified.accepted_create.digest_suite()
            || self.event_id.digest_suite_code().digest_suite()
                != self.last_verified.accepted_create.digest_suite()
        {
            return Err(WireError::Protocol(
                "creator rejection lost its original diagnostic".into(),
            ));
        }
        Ok(())
    }
    pub(super) fn validate_original(&self, record: &MlsCreatorBootstrapRecord) -> Result<()> {
        self.validate_tombstone(record.intent())?;
        let queued = record.queued_genesis().ok_or_else(|| {
            WireError::Protocol("creator rejection lost its exact signed original".into())
        })?;
        if &self.event_id != queued.signed_genesis().event_id()
            || self.canonical_bytes_digest != queued.canonical_bytes_digest
            || self.signed_genesis.as_ref() != queued.signed_genesis()
        {
            return Err(WireError::Protocol(
                "creator rejection changed the rejected bytes".into(),
            ));
        }
        Ok(())
    }
    /// Retain public signed evidence after erasing a closed attempt's private
    /// unit, so a host can identify its derived unaccepted epoch-zero cache.
    pub fn matches_epoch_zero_public_material(
        &self,
        group_info: &[u8],
        tree: &[u8],
    ) -> Result<bool> {
        self.validate_tombstone(&self.intent)?;
        let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(serde_json::Value::Object(
                self.signed_genesis
                    .event()
                    .payload
                    .clone()
                    .into_iter()
                    .collect(),
            ))?;
        payload.validate()?;
        let matches = |reference: &arkret_wire::BlobRef, bytes: &[u8]| -> Result<bool> {
            let digest = arkret_models_kernel::mls_group_state_material::material_digest_from_ref(
                reference,
            )?;
            Ok(digest.as_str()
                == arkret_canonical::canonical::digest(digest.digest_suite()?, bytes))
        };
        Ok(matches(&payload.group_info_ref, group_info)?
            && matches(&payload.ratchet_tree_ref, tree)?)
    }
    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }
    pub fn canonical_bytes_digest(&self) -> &arkret_wire::Hash {
        &self.canonical_bytes_digest
    }
    pub fn reason_code(&self) -> &str {
        &self.reason_code
    }
}

/// The local invariant that stopped an authenticated creator recovery unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlsCreatorBootstrapInvariant {
    RecordBinding,
    QueueBinding,
    PrivateMaterial,
    PublicMaterial,
    SignedBytes,
    AcceptedResult,
    ReadyIndex,
}

impl MlsCreatorBootstrapInvariant {
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::RecordBinding => "creator_record_binding_mismatch",
            Self::QueueBinding => "creator_queue_binding_mismatch",
            Self::PrivateMaterial => "creator_private_material_mismatch",
            Self::PublicMaterial => "creator_public_material_mismatch",
            Self::SignedBytes => "creator_signed_bytes_mismatch",
            Self::AcceptedResult => "creator_accepted_result_mismatch",
            Self::ReadyIndex => "creator_ready_index_mismatch",
        }
    }
}

/// Exact accepted evidence already verified by the host, retained only for
/// quarantine diagnosis. Neither branch permits a private install or send.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MlsCreatorBootstrapKnownGenesis {
    Original {
        acceptance: Box<MlsCreatorBootstrapAcceptedGenesis>,
    },
    Winner {
        winner: Box<MlsCreatorBootstrapWinner>,
    },
}

impl MlsCreatorBootstrapKnownGenesis {
    /// Hosts independently authenticate this accepted row and authority root.
    /// A closed/original Event is retained as a contradiction, never adopted.
    pub fn authenticated_winner(
        record: &MlsCreatorBootstrapRecord,
        accepted: arkret_wire::CommittedEventFullView,
        authority_root: impl Into<MlsCreatorBootstrapAuthority>,
    ) -> Result<Self> {
        let authority_root = authority_root.into();
        let create = record.accepted_create().ok_or_else(|| {
            WireError::Protocol("known creator winner lost scope-create authority".into())
        })?;
        Ok(Self::Winner {
            winner: Box::new(MlsCreatorBootstrapWinner::from_accepted(
                record.intent(),
                create.clone(),
                accepted,
                authority_root,
            )?),
        })
    }
}

/// A local terminal diagnostic, retaining the authenticated original even if
/// its corrupt recovery unit cannot deserialize into the active record DTO.
/// Hosts authenticate the vault and independently verify any known winner.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapQuarantine {
    pub(super) last_state: arkret_wire::MlsCreatorBootstrapState,
    pub(super) invariant: MlsCreatorBootstrapInvariant,
    pub(super) invariant_detail: String,
    pub(super) event_id: Option<EventId>,
    pub(super) canonical_bytes_digest: Option<arkret_wire::Hash>,
    pub(super) outbound_queue_item_id: Option<EventId>,
    pub(super) accepted_winner: Option<Box<MlsCreatorBootstrapKnownGenesis>>,
    pub(super) reason_code: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) detected_at: arkret_canonical::Timestamp,
    pub(super) recovery_record: Box<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) related_recovery_records: Vec<serde_json::Value>,
    pub(super) recovery_queue_items: Vec<serde_json::Value>,
}

impl MlsCreatorBootstrapQuarantine {
    pub(super) fn original_attempt(mut raw: &serde_json::Value) -> &serde_json::Value {
        while let Some(inner) = raw
            .get("rejected_record")
            .or_else(|| raw.get("loser_record"))
        {
            raw = inner;
        }
        raw
    }
    pub(super) fn signed_coordinates(
        raw: &serde_json::Value,
    ) -> (Option<EventId>, Option<arkret_wire::Hash>, Option<EventId>) {
        let queued = Self::original_attempt(raw).get("queued_genesis");
        let typed = |value: Option<&serde_json::Value>| {
            value
                .cloned()
                .and_then(|value| serde_json::from_value::<EventId>(value).ok())
        };
        (
            typed(queued.and_then(|queued| queued.pointer("/signed_genesis/event/event_id"))),
            queued
                .and_then(|queued| queued.get("canonical_bytes_digest"))
                .cloned()
                .and_then(|value| serde_json::from_value(value).ok()),
            typed(queued.and_then(|queued| queued.get("outbound_queue_item_id"))),
        )
    }
    pub(super) fn validate_binding(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        let original_intent: MlsCreatorBootstrapIntent =
            serde_json::from_value(self.recovery_record.get("intent").cloned().ok_or_else(
                || WireError::Protocol("quarantine lost its original intent".into()),
            )?)?;
        let coordinates = Self::signed_coordinates(&self.recovery_record);
        if &original_intent != intent
            || self
                .recovery_record
                .get("state")
                .and_then(serde_json::Value::as_str)
                != Some(self.last_state.as_str())
            || self.last_state.failure_disposition()
                != arkret_wire::MlsCreatorBootstrapFailureDisposition::Quarantined
            || self.invariant_detail.trim().is_empty()
            || self.reason_code != self.invariant.reason_code()
            || self.detected_at != arkret_canonical::normalize_timestamp_canonical(self.detected_at)
            || (
                &self.event_id,
                &self.canonical_bytes_digest,
                &self.outbound_queue_item_id,
            ) != (&coordinates.0, &coordinates.1, &coordinates.2)
        {
            return Err(WireError::Protocol(
                "creator quarantine changed its original diagnostic or logical key".into(),
            ));
        }
        for raw in &self.related_recovery_records {
            let related: MlsCreatorBootstrapIntent = serde_json::from_value(
                raw.get("intent")
                    .cloned()
                    .ok_or_else(|| WireError::Protocol("related recovery lost intent".into()))?,
            )?;
            related.validate()?;
            let state = raw
                .get("state")
                .and_then(serde_json::Value::as_str)
                .and_then(arkret_wire::MlsCreatorBootstrapState::from_wire)
                .ok_or_else(|| {
                    WireError::Protocol("related recovery lost its last state".into())
                })?;
            if related.owner_actor_id() != intent.owner_actor_id()
                || related.effective_scope() != intent.effective_scope()
                || state.failure_disposition()
                    != arkret_wire::MlsCreatorBootstrapFailureDisposition::Quarantined
            {
                return Err(WireError::Protocol(
                    "related quarantine material changed its logical key or terminal state".into(),
                ));
            }
        }
        if let Some(known) = &self.accepted_winner {
            match known.as_ref() {
                MlsCreatorBootstrapKnownGenesis::Original { acceptance } => {
                    let queued: MlsCreatorBootstrapQueuedGenesis = serde_json::from_value(
                        Self::original_attempt(&self.recovery_record)
                            .get("queued_genesis")
                            .cloned()
                            .ok_or_else(|| {
                                WireError::Protocol(
                                    "quarantine accepted original lost its signed bytes".into(),
                                )
                            })?,
                    )?;
                    acceptance.validate_binding(intent, &queued)?;
                }
                MlsCreatorBootstrapKnownGenesis::Winner { winner } => {
                    winner.validate_scope_binding(
                        intent,
                        intent
                            .scope_create_event_id()
                            .digest_suite_code()
                            .digest_suite(),
                    )?;
                }
            }
        }
        Ok(())
    }
    pub fn last_state(&self) -> arkret_wire::MlsCreatorBootstrapState {
        self.last_state
    }
    pub fn invariant(&self) -> MlsCreatorBootstrapInvariant {
        self.invariant
    }
    pub fn event_id(&self) -> Option<&EventId> {
        self.event_id.as_ref()
    }
    pub fn outbound_queue_item_id(&self) -> Option<&EventId> {
        self.outbound_queue_item_id.as_ref()
    }
    pub fn recovery_record(&self) -> &serde_json::Value {
        &self.recovery_record
    }
    pub fn related_recovery_records(&self) -> &[serde_json::Value] {
        &self.related_recovery_records
    }
    pub fn recovery_queue_items(&self) -> &[serde_json::Value] {
        &self.recovery_queue_items
    }
    pub fn accepted_winner(&self) -> Option<&MlsCreatorBootstrapKnownGenesis> {
        self.accepted_winner.as_deref()
    }
}

/// Durable recovery units of the normative creator transaction.
/// Hosts authenticate evidence before committing a transition;
/// the checks here bind the saved bytes, not their signatures.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum MlsCreatorBootstrapRecord {
    GenesisIntentPersisted {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
    },
    RealmAccepted {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
    },
    GovernanceResultPinned {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
        governance_evidence: Box<MlsCreatorBootstrapGovernanceEvidence>,
    },
    Epoch0StatePersisted {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
        governance_evidence: Box<MlsCreatorBootstrapGovernanceEvidence>,
        epoch_zero: Box<MlsCreatorBootstrapEpochZero>,
    },
    GenesisQueued {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
        governance_evidence: Box<MlsCreatorBootstrapGovernanceEvidence>,
        epoch_zero: Box<MlsCreatorBootstrapEpochZero>,
        queued_genesis: Box<MlsCreatorBootstrapQueuedGenesis>,
    },
    GenesisAccepted {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
        governance_evidence: Box<MlsCreatorBootstrapGovernanceEvidence>,
        epoch_zero: Box<MlsCreatorBootstrapEpochZero>,
        queued_genesis: Box<MlsCreatorBootstrapQueuedGenesis>,
        accepted_genesis: Box<MlsCreatorBootstrapAcceptedGenesis>,
    },
    ArtifactsConverged {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
        governance_evidence: Box<MlsCreatorBootstrapGovernanceEvidence>,
        epoch_zero: Box<MlsCreatorBootstrapEpochZero>,
        queued_genesis: Box<MlsCreatorBootstrapQueuedGenesis>,
        accepted_genesis: Box<MlsCreatorBootstrapAcceptedGenesis>,
        artifacts: Box<MlsCreatorBootstrapArtifacts>,
    },
    Ready {
        intent: Box<MlsCreatorBootstrapIntent>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        closed_attempts: Vec<MlsCreatorBootstrapRejection>,
        accepted_create: Box<MlsCreatorBootstrapAcceptedCreate>,
        #[serde(
            serialize_with = "arkret_wire::stored_snapshot::serialize",
            deserialize_with = "restore_boxed_snapshot"
        )]
        genesis_absence: Box<arkret_wire::RealmStateSnapshot>,
        governance_evidence: Box<MlsCreatorBootstrapGovernanceEvidence>,
        epoch_zero: Box<MlsCreatorBootstrapEpochZero>,
        queued_genesis: Box<MlsCreatorBootstrapQueuedGenesis>,
        accepted_genesis: Box<MlsCreatorBootstrapAcceptedGenesis>,
        artifacts: Box<MlsCreatorBootstrapArtifacts>,
        ready_receipt: Box<MlsCreatorBootstrapReadyReceipt>,
    },
    Rejected {
        intent: Box<MlsCreatorBootstrapIntent>,
        rejection: Box<MlsCreatorBootstrapRejection>,
        rejected_record: Box<MlsCreatorBootstrapRecord>,
    },
    Superseded {
        intent: Box<MlsCreatorBootstrapIntent>,
        winner: Box<MlsCreatorBootstrapWinner>,
        loser_genesis: Option<(EventId, arkret_wire::Hash)>,
        loser_record: Box<MlsCreatorBootstrapRecord>,
    },
    Quarantined {
        intent: Box<MlsCreatorBootstrapIntent>,
        diagnostic: Box<MlsCreatorBootstrapQuarantine>,
    },
}

fn restore_boxed_snapshot<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Box<arkret_wire::RealmStateSnapshot>, D::Error> {
    arkret_wire::stored_snapshot::deserialize(de).map(Box::new)
}
