//! Reference core Collaboration Realm reducer (`replay-reducer`).
//!
//! Enforces the hard boundary between uncommitted Event drafts and authority-committed
//! shared state (`AK-SDK-004` / `AK-SDK-008` / `AK-SDK-011`):
//! - Without a valid covering `StreamCommit` bound to the exact `EventId` and `StreamRef`, shared
//!   `CurrentState` and the authorization baseline undergo ZERO mutation.
//! - Every CAS precondition (`expected_commit_id` across Realm settings, Spaces, Strands, Messages,
//!   Relations, and CapabilityGrants) fails closed with zero partial write on mismatch.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use arkret_canonical::{Timestamp, canonical_json_bytes, sha256_digest};
use arkret_event_draft::EventPayloadExt;
use arkret_identifiers::{
    EventId, GrantId, MessageId, RealmId, RelationId, SpaceId, StrandId, StreamCommitId,
};
use arkret_identity::RealmAuthorityKeyMap;
use arkret_models_kernel::events_payloads::CapabilityGrantPayload;
use arkret_models_kernel::governance::grant_constraint::{CapabilityGrant, CapabilitySubject};
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_signatures::PublicKeyMaterial;
use arkret_wire::{ActorId, CurrentRevision, Event, EventKind, PatchOp, StreamCommit, StreamRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{
    Result, ValidatorError, ensure_closed_object, parse_public_key_argument,
    parse_strict_json_document,
};
use crate::event_verifier::{EventVerificationOptions, ReferenceEventVerifier};
use crate::stream_observer::{
    InitialStreamAnchor, ReferenceStreamCommitObserver, StreamObservationStatus,
    parse_key_directory_map,
};

/// Input step inside a reducer transcript.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReducerTranscriptStep {
    pub event: Event,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<StreamCommit>,
}

/// Outcome category for one replayed transcript step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReducerStepStatus {
    Applied,
    IdempotentReplay,
    IgnoredUncommitted,
    RejectedInvalidCommit,
    RejectedInvalidEvent,
    RejectedCasConflict,
    RejectedPreconditionFailed,
}

/// Per-step diagnostic and state-mutation witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReducerStepOutcome {
    pub index: usize,
    pub event_id: EventId,
    pub event_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_id: Option<StreamCommitId>,
    pub status: ReducerStepStatus,
    pub mutated_shared_state: bool,
    pub state_digest_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedRealmState {
    pub realm_id: RealmId,
    pub purpose: String,
    pub controller: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub revision: CurrentRevision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_revision: Option<CurrentRevision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_strand_id: Option<StrandId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedMemberState {
    pub member_id: ActorId,
    pub membership: String,
    pub revision: CurrentRevision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedSpaceState {
    pub space_id: SpaceId,
    pub space_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_space_id: Option<SpaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<String>,
    pub lifecycle_state: String,
    pub revision: CurrentRevision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedStrandState {
    pub strand_id: StrandId,
    pub strand_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_rank: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_space_id: Option<SpaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_space_id: Option<SpaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_rank: Option<String>,
    pub lifecycle_state: String,
    pub revision: CurrentRevision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedMessageState {
    pub message_id: MessageId,
    pub strand_id: StrandId,
    pub author: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_body: Option<String>,
    pub encrypted: bool,
    pub redacted: bool,
    pub revision_count: u64,
    pub active_reactions: Vec<String>,
    pub revision: CurrentRevision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedRelationState {
    pub relation_id: RelationId,
    pub relation_kind: String,
    pub lifecycle_state: String,
    pub revision: CurrentRevision,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectedCapabilityState {
    pub grant_id: GrantId,
    pub issuer_id: ActorId,
    pub subject_summary: String,
    pub actions: Vec<String>,
    pub active: bool,
    pub grant_detail: CapabilityGrant,
    pub revision: CurrentRevision,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SharedProjectedSnapshot {
    realms: BTreeMap<RealmId, ProjectedRealmState>,
    members: BTreeMap<(RealmId, String), ProjectedMemberState>,
    spaces: BTreeMap<SpaceId, ProjectedSpaceState>,
    strands: BTreeMap<StrandId, ProjectedStrandState>,
    messages: BTreeMap<MessageId, ProjectedMessageState>,
    redacted_targets: BTreeSet<String>,
    relations: BTreeMap<RelationId, ProjectedRelationState>,
    capabilities: BTreeMap<GrantId, ProjectedCapabilityState>,
}

/// Complete replay verdict and deterministic projected state emitted by `replay-reducer`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReducerReplaySummary {
    pub valid: bool,
    pub total_steps: usize,
    pub applied_steps: usize,
    pub idempotent_replays: usize,
    pub ignored_uncommitted_steps: usize,
    pub rejected_steps: usize,
    pub final_state_digest: String,
    pub steps: Vec<ReducerStepOutcome>,
    pub realms: Vec<ProjectedRealmState>,
    pub members: Vec<ProjectedMemberState>,
    pub spaces: Vec<ProjectedSpaceState>,
    pub strands: Vec<ProjectedStrandState>,
    pub messages: Vec<ProjectedMessageState>,
    pub redacted_targets: Vec<String>,
    pub relations: Vec<ProjectedRelationState>,
    pub capabilities: Vec<ProjectedCapabilityState>,
}

/// Deterministic reference core reducer pairing [`ReferenceEventVerifier`] and
/// [`ReferenceStreamCommitObserver`] with CAS-checked state projection.
pub struct ReferenceCoreReducer {
    event_verifier: ReferenceEventVerifier,
    stream_observer: ReferenceStreamCommitObserver,
    event_keys: BTreeMap<String, PublicKeyMaterial>,
    default_event_key: Option<PublicKeyMaterial>,
    allow_published_fixture_material: bool,
    state: SharedProjectedSnapshot,
}

impl ReferenceCoreReducer {
    pub fn new(
        event_verifier: ReferenceEventVerifier,
        stream_observer: ReferenceStreamCommitObserver,
    ) -> Self {
        Self {
            event_verifier,
            stream_observer,
            event_keys: BTreeMap::new(),
            default_event_key: None,
            allow_published_fixture_material: false,
            state: SharedProjectedSnapshot::default(),
        }
    }

    pub fn with_event_keys(
        mut self,
        event_keys: BTreeMap<String, PublicKeyMaterial>,
        default_event_key: Option<PublicKeyMaterial>,
    ) -> Self {
        self.event_keys = event_keys;
        self.default_event_key = default_event_key;
        self
    }

    pub fn with_allow_published_fixture_material(mut self, allow: bool) -> Self {
        self.allow_published_fixture_material = allow;
        self
    }

    pub fn state_digest(&self) -> Result<String> {
        let jcs = canonical_json_bytes(&self.state)?;
        Ok(sha256_digest(&jcs))
    }

    pub fn active_capability_grants(&self, realm_id: &RealmId) -> Vec<CapabilityGrant> {
        self.state
            .capabilities
            .values()
            .filter(|cap| cap.active && cap.grant_detail.realm_id.as_ref() == Some(realm_id))
            .map(|cap| cap.grant_detail.clone())
            .collect()
    }

    pub fn projected_strand(&self, strand_id: &StrandId) -> Option<&ProjectedStrandState> {
        self.state.strands.get(strand_id)
    }

    pub fn projected_space(&self, space_id: &SpaceId) -> Option<&ProjectedSpaceState> {
        self.state.spaces.get(space_id)
    }

    pub fn projected_message(&self, message_id: &MessageId) -> Option<&ProjectedMessageState> {
        self.state.messages.get(message_id)
    }

    /// Process one `(Event, Option<StreamCommit>)` step.
    ///
    /// - If `commit` is `None`, returns `IgnoredUncommitted` with zero shared-state mutation.
    /// - If `commit` does not bind `event.event_id` and `event.stream_ref()`, or fails
    ///   `ReferenceStreamCommitObserver`, returns `RejectedInvalidCommit` with zero mutation.
    /// - If `event` fails the 3-stage `ReferenceEventVerifier`, returns `RejectedInvalidEvent` with
    ///   zero mutation.
    /// - If CAS `expected_commit_id` or object preconditions fail, returns `RejectedCasConflict` /
    ///   `RejectedPreconditionFailed` with zero mutation (transactional clone).
    pub fn apply_step(
        &mut self,
        index: usize,
        raw_event_doc: &Value,
        raw_commit_doc: Option<&Value>,
    ) -> Result<ReducerStepOutcome> {
        let jcs_event_bytes = canonical_json_bytes(raw_event_doc)?;
        let preview_event: Event = serde_json::from_value(raw_event_doc.clone())?;
        let digest_before = self.state_digest()?;

        // Rule AK-SDK-004 / AK-SDK-008 / AK-SDK-011: No covering StreamCommit => zero shared
        // mutation.
        let Some(commit_doc) = raw_commit_doc else {
            return Ok(ReducerStepOutcome {
                index,
                event_id: preview_event.event_id,
                event_kind: preview_event.kind.as_str().to_owned(),
                commit_id: None,
                status: ReducerStepStatus::IgnoredUncommitted,
                mutated_shared_state: false,
                state_digest_after: digest_before,
                reason_code: Some("uncommitted_event_ignored".to_owned()),
                detail: Some(
                    "Event carries no covering StreamCommit; shared CurrentState and authorization baseline remain untouched"
                        .to_owned(),
                ),
            });
        };

        let commit: StreamCommit = serde_json::from_value(commit_doc.clone())?;
        let expected_stream = match preview_event.stream_ref() {
            Ok(stream) => stream,
            Err(err) => {
                return Ok(ReducerStepOutcome {
                    index,
                    event_id: preview_event.event_id,
                    event_kind: preview_event.kind.as_str().to_owned(),
                    commit_id: Some(commit.commit_id),
                    status: ReducerStepStatus::RejectedInvalidEvent,
                    mutated_shared_state: false,
                    state_digest_after: digest_before,
                    reason_code: Some("invalid_event_scope".to_owned()),
                    detail: Some(err.to_string()),
                });
            }
        };

        if commit.event_ref != preview_event.event_id || commit.stream_ref != expected_stream {
            let detail_msg = format!(
                "StreamCommit (event_id={}, stream_ref={:?}) does not bind Event (event_id={}, stream_ref={:?})",
                commit.event_ref, commit.stream_ref, preview_event.event_id, expected_stream
            );
            return Ok(ReducerStepOutcome {
                index,
                event_id: preview_event.event_id,
                event_kind: preview_event.kind.as_str().to_owned(),
                commit_id: Some(commit.commit_id),
                status: ReducerStepStatus::RejectedInvalidCommit,
                mutated_shared_state: false,
                state_digest_after: digest_before,
                reason_code: Some("commit_event_binding_mismatch".to_owned()),
                detail: Some(detail_msg),
            });
        }

        // Verify Event 3-stage pipeline BEFORE mutating stream observer or state.
        let producer_key = preview_event
            .producer_proof
            .as_ref()
            .and_then(|proof| {
                self.event_keys
                    .get(proof.verification_method.as_str())
                    .cloned()
            })
            .or_else(|| self.default_event_key.clone());
        let event_verdict = self.event_verifier.verify_event_bytes(
            &jcs_event_bytes,
            &EventVerificationOptions {
                public_key: producer_key,
                allow_published_fixture_material: self.allow_published_fixture_material,
            },
        );
        if !event_verdict.valid {
            return Ok(ReducerStepOutcome {
                index,
                event_id: preview_event.event_id,
                event_kind: preview_event.kind.as_str().to_owned(),
                commit_id: Some(commit.commit_id),
                status: ReducerStepStatus::RejectedInvalidEvent,
                mutated_shared_state: false,
                state_digest_after: digest_before,
                reason_code: event_verdict.reason_code,
                detail: event_verdict.error_message,
            });
        }

        let obs = self
            .stream_observer
            .observe_commit_document(index, commit_doc)?;
        match obs.status {
            StreamObservationStatus::IdempotentReplay => {
                return Ok(ReducerStepOutcome {
                    index,
                    event_id: preview_event.event_id,
                    event_kind: preview_event.kind.as_str().to_owned(),
                    commit_id: Some(commit.commit_id),
                    status: ReducerStepStatus::IdempotentReplay,
                    mutated_shared_state: false,
                    state_digest_after: digest_before,
                    reason_code: None,
                    detail: obs.detail,
                });
            }
            StreamObservationStatus::FrozenEquivocation
            | StreamObservationStatus::RejectedFrozenStream
            | StreamObservationStatus::RejectedInvalid => {
                return Ok(ReducerStepOutcome {
                    index,
                    event_id: preview_event.event_id,
                    event_kind: preview_event.kind.as_str().to_owned(),
                    commit_id: Some(commit.commit_id),
                    status: ReducerStepStatus::RejectedInvalidCommit,
                    mutated_shared_state: false,
                    state_digest_after: digest_before,
                    reason_code: obs.reason_code,
                    detail: obs.detail,
                });
            }
            StreamObservationStatus::Accepted => {}
        }

        let revision = CurrentRevision {
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        };

        // Execute state transition on a transactional clone so any CAS mismatch or invalid
        // precondition leaves self.state byte-identical (fail-closed zero-write).
        let mut candidate = self.state.clone();
        match apply_committed_event_to_snapshot(
            &mut candidate,
            &preview_event,
            &commit.stream_ref,
            &revision,
        ) {
            Ok(()) => {
                self.state = candidate;
                let digest_after = self.state_digest()?;
                let mutated = digest_after != digest_before;
                Ok(ReducerStepOutcome {
                    index,
                    event_id: preview_event.event_id,
                    event_kind: preview_event.kind.as_str().to_owned(),
                    commit_id: Some(commit.commit_id),
                    status: ReducerStepStatus::Applied,
                    mutated_shared_state: mutated,
                    state_digest_after: digest_after,
                    reason_code: None,
                    detail: None,
                })
            }
            Err(ProjectionRejection::CasConflict(detail)) => Ok(ReducerStepOutcome {
                index,
                event_id: preview_event.event_id,
                event_kind: preview_event.kind.as_str().to_owned(),
                commit_id: Some(commit.commit_id),
                status: ReducerStepStatus::RejectedCasConflict,
                mutated_shared_state: false,
                state_digest_after: digest_before,
                reason_code: Some("commit_revision_mismatch".to_owned()),
                detail: Some(detail),
            }),
            Err(ProjectionRejection::Precondition(code, detail)) => Ok(ReducerStepOutcome {
                index,
                event_id: preview_event.event_id,
                event_kind: preview_event.kind.as_str().to_owned(),
                commit_id: Some(commit.commit_id),
                status: ReducerStepStatus::RejectedPreconditionFailed,
                mutated_shared_state: false,
                state_digest_after: digest_before,
                reason_code: Some(code.to_owned()),
                detail: Some(detail),
            }),
        }
    }

    pub fn into_summary(self, steps: Vec<ReducerStepOutcome>) -> Result<ReducerReplaySummary> {
        let final_state_digest = self.state_digest()?;
        let mut applied_steps = 0usize;
        let mut idempotent_replays = 0usize;
        let mut ignored_uncommitted_steps = 0usize;
        let mut rejected_steps = 0usize;

        for step in &steps {
            match step.status {
                ReducerStepStatus::Applied => applied_steps += 1,
                ReducerStepStatus::IdempotentReplay => idempotent_replays += 1,
                ReducerStepStatus::IgnoredUncommitted => ignored_uncommitted_steps += 1,
                ReducerStepStatus::RejectedInvalidCommit
                | ReducerStepStatus::RejectedInvalidEvent
                | ReducerStepStatus::RejectedCasConflict
                | ReducerStepStatus::RejectedPreconditionFailed => rejected_steps += 1,
            }
        }

        let valid = rejected_steps == 0 && self.stream_observer.frozen_stream_count() == 0;

        Ok(ReducerReplaySummary {
            valid,
            total_steps: steps.len(),
            applied_steps,
            idempotent_replays,
            ignored_uncommitted_steps,
            rejected_steps,
            final_state_digest,
            steps,
            realms: self.state.realms.into_values().collect(),
            members: self.state.members.into_values().collect(),
            spaces: self.state.spaces.into_values().collect(),
            strands: self.state.strands.into_values().collect(),
            messages: self.state.messages.into_values().collect(),
            redacted_targets: self.state.redacted_targets.into_iter().collect(),
            relations: self.state.relations.into_values().collect(),
            capabilities: self.state.capabilities.into_values().collect(),
        })
    }
}

enum ProjectionRejection {
    CasConflict(String),
    Precondition(&'static str, String),
}

fn require_realm_from_stream(
    stream_ref: &StreamRef,
) -> std::result::Result<RealmId, ProjectionRejection> {
    stream_ref.realm_id().cloned().ok_or_else(|| {
        ProjectionRejection::Precondition(
            "missing_realm_scope",
            "stream_ref does not address a Realm".to_owned(),
        )
    })
}

fn apply_committed_event_to_snapshot(
    snapshot: &mut SharedProjectedSnapshot,
    event: &Event,
    stream_ref: &StreamRef,
    revision: &CurrentRevision,
) -> std::result::Result<(), ProjectionRejection> {
    match &event.kind {
        EventKind::RealmCreate => {
            let payload = event.as_realm_create().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let derived_realm_id = RealmId::from_event_id(&event.event_id);
            if snapshot.realms.contains_key(&derived_realm_id) {
                return Err(ProjectionRejection::Precondition(
                    "duplicate_realm_genesis",
                    format!("Realm {derived_realm_id} already exists"),
                ));
            }
            let purpose_str = serde_json::to_value(payload.object.purpose)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "collaboration".to_owned());
            snapshot.realms.insert(
                derived_realm_id.clone(),
                ProjectedRealmState {
                    realm_id: derived_realm_id,
                    purpose: purpose_str,
                    controller: event.actor_id.clone(),
                    title: None,
                    summary: None,
                    revision: revision.clone(),
                    settings_revision: None,
                    default_strand_id: None,
                },
            );
        }
        EventKind::RealmProfile => {
            let realm_id = require_realm_from_stream(stream_ref)?;
            let payload = event.as_realm_profile().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let realm = snapshot.realms.get_mut(&realm_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Realm {realm_id} not initialized"),
                )
            })?;
            let profile_json = serde_json::to_value(&payload).map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            if let Some(expected_raw) = profile_json
                .get("expected_commit_id")
                .and_then(Value::as_str)
                && realm.revision.commit_id.as_str() != expected_raw
            {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Realm profile expected_commit_id={expected_raw} does not match current={}",
                    realm.revision.commit_id
                )));
            }
            if let Some(profile_obj) = profile_json.get("profile").and_then(Value::as_object) {
                realm.title = profile_obj
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                realm.summary = profile_obj
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            realm.revision = revision.clone();
        }
        EventKind::RealmSettingsUpdate => {
            let realm_id = require_realm_from_stream(stream_ref)?;
            let payload = event.as_realm_settings_update().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let realm = snapshot.realms.get_mut(&realm_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Realm {realm_id} not initialized"),
                )
            })?;
            match (&realm.settings_revision, &payload.expected_commit_id) {
                (None, None) => {}
                (Some(current), Some(expected)) if &current.commit_id == expected => {}
                (current, expected) => {
                    return Err(ProjectionRejection::CasConflict(format!(
                        "Realm settings expected_commit_id={expected:?} does not match current={:?}",
                        current.as_ref().map(|rev| &rev.commit_id)
                    )));
                }
            }
            realm.default_strand_id = payload.settings.default_strand_id.clone();
            realm.settings_revision = Some(revision.clone());
            realm.revision = revision.clone();
        }
        EventKind::MemberState => {
            let realm_id = require_realm_from_stream(stream_ref)?;
            let payload = event.as_member_state().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let state_label = match payload.membership {
                MembershipPayloadState::Join => "joined",
                MembershipPayloadState::Knock => "knocking",
                MembershipPayloadState::Leave => "left",
                MembershipPayloadState::Ban => "banned",
            };
            let member_key = serde_json::to_string(&payload.member_id).unwrap_or_default();
            snapshot.members.insert(
                (realm_id, member_key),
                ProjectedMemberState {
                    member_id: payload.member_id,
                    membership: state_label.to_owned(),
                    revision: revision.clone(),
                },
            );
        }
        EventKind::SpaceCreate => {
            let _realm_id = require_realm_from_stream(stream_ref)?;
            let payload = event.as_space_create().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let space_id = SpaceId::from_event_id(&event.event_id);
            if snapshot.spaces.contains_key(&space_id) {
                return Err(ProjectionRejection::Precondition(
                    "duplicate_object",
                    format!("Space {space_id} already exists"),
                ));
            }
            let kind_str = payload.object.kind;
            snapshot.spaces.insert(
                space_id.clone(),
                ProjectedSpaceState {
                    space_id,
                    space_kind: kind_str,
                    title: payload.object.title.clone(),
                    parent_space_id: payload.object.parent_space_id.clone(),
                    rank: payload.object.rank.clone(),
                    lifecycle_state: "active".to_owned(),
                    revision: revision.clone(),
                },
            );
        }
        EventKind::SpaceUpdate => {
            let payload = event.as_space_update().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let space = snapshot.spaces.get_mut(&payload.space_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Space {} does not exist", payload.space_id),
                )
            })?;
            if space.lifecycle_state != "active" {
                return Err(ProjectionRejection::Precondition(
                    "invalid_lifecycle_state",
                    format!(
                        "Space {} is '{}', expected active",
                        space.space_id, space.lifecycle_state
                    ),
                ));
            }
            if space.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Space {} expected_commit_id={} does not match current={}",
                    space.space_id, payload.expected_commit_id, space.revision.commit_id
                )));
            }
            for (path, op) in payload.patch.iter() {
                match path.as_str() {
                    "title" => space.title = patch_op_optional_string(op),
                    "rank" => space.rank = patch_op_optional_string(op),
                    _ => {}
                }
            }
            space.revision = revision.clone();
        }
        EventKind::SpaceParent => {
            let payload = event.as_space_parent().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let space = snapshot.spaces.get_mut(&payload.space_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Space {} does not exist", payload.space_id),
                )
            })?;
            if space.parent_space_id != payload.expected_parent_space_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Space {} expected_parent_space_id={:?} does not match current={:?}",
                    space.space_id, payload.expected_parent_space_id, space.parent_space_id
                )));
            }
            space.parent_space_id = payload.parent_space_id.clone();
            space.revision = revision.clone();
        }
        EventKind::SpaceArchive => {
            let payload = event.as_space_archive().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let space = snapshot.spaces.get_mut(&payload.space_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Space {} does not exist", payload.space_id),
                )
            })?;
            if space.lifecycle_state != "active" {
                return Err(ProjectionRejection::Precondition(
                    "invalid_lifecycle_state",
                    format!(
                        "Space {} cannot be archived from '{}'",
                        space.space_id, space.lifecycle_state
                    ),
                ));
            }
            if space.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Space {} expected_commit_id={} does not match current={}",
                    space.space_id, payload.expected_commit_id, space.revision.commit_id
                )));
            }
            space.lifecycle_state = "archived".to_owned();
            space.revision = revision.clone();
        }
        EventKind::SpaceRestore => {
            let payload = event.as_space_restore().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let space = snapshot.spaces.get_mut(&payload.space_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Space {} does not exist", payload.space_id),
                )
            })?;
            if space.lifecycle_state != "archived" {
                return Err(ProjectionRejection::Precondition(
                    "invalid_lifecycle_state",
                    format!(
                        "Space {} cannot be restored from '{}'",
                        space.space_id, space.lifecycle_state
                    ),
                ));
            }
            if space.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Space {} expected_commit_id={} does not match current={}",
                    space.space_id, payload.expected_commit_id, space.revision.commit_id
                )));
            }
            space.lifecycle_state = "active".to_owned();
            space.revision = revision.clone();
        }
        EventKind::SpaceTombstone => {
            let payload = event.as_space_tombstone().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let space = snapshot.spaces.get_mut(&payload.space_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Space {} does not exist", payload.space_id),
                )
            })?;
            if space.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Space {} expected_commit_id={} does not match current={}",
                    space.space_id, payload.expected_commit_id, space.revision.commit_id
                )));
            }
            space.lifecycle_state = "tombstoned".to_owned();
            space.revision = revision.clone();
        }
        EventKind::StrandCreate => {
            let _realm_id = require_realm_from_stream(stream_ref)?;
            let payload = event.as_strand_create().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand_id = StrandId::from_event_id(&event.event_id);
            if snapshot.strands.contains_key(&strand_id) {
                return Err(ProjectionRejection::Precondition(
                    "duplicate_object",
                    format!("Strand {strand_id} already exists"),
                ));
            }
            let strand_kind = "discussion".to_owned();
            let title = payload
                .object
                .metadata
                .as_ref()
                .and_then(|m| m.title.clone());
            let (board_space_id, container_space_id, placement_rank) =
                if let Some(placement) = &payload.initial_placement {
                    (
                        Some(placement.board_space_id.clone()),
                        Some(placement.target_space_id.clone()),
                        Some(placement.rank.clone()),
                    )
                } else {
                    (None, None, None)
                };
            snapshot.strands.insert(
                strand_id.clone(),
                ProjectedStrandState {
                    strand_id,
                    strand_kind,
                    title,
                    chat_rank: payload.object.chat_rank.clone(),
                    stage: None,
                    board_space_id,
                    container_space_id,
                    placement_rank,
                    lifecycle_state: "active".to_owned(),
                    revision: revision.clone(),
                },
            );
        }
        EventKind::StrandUpdate => {
            let payload = event.as_strand_update().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            if strand.lifecycle_state != "active" {
                return Err(ProjectionRejection::Precondition(
                    "invalid_lifecycle_state",
                    format!(
                        "Strand {} is '{}', expected active",
                        strand.strand_id, strand.lifecycle_state
                    ),
                ));
            }
            if let Some(expected) = &payload.expected_commit_id
                && &strand.revision.commit_id != expected
            {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Strand {} expected_commit_id={expected} does not match current={}",
                    strand.strand_id, strand.revision.commit_id
                )));
            }
            for (path, op) in payload.patch.iter() {
                match path.as_str() {
                    "metadata.title" | "title" => strand.title = patch_op_optional_string(op),
                    "chat_rank" => strand.chat_rank = patch_op_optional_string(op),
                    _ => {}
                }
            }
            strand.revision = revision.clone();
        }
        EventKind::StrandTracksUpdate => {
            let payload = event.as_strand_tracks_update().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            if strand.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Strand {} expected_commit_id={} does not match current={}",
                    strand.strand_id, payload.expected_commit_id, strand.revision.commit_id
                )));
            }
            strand.revision = revision.clone();
        }
        EventKind::StrandStageSet => {
            let payload = event.as_strand_stage_set().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            if strand.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Strand {} expected_commit_id={} does not match current={}",
                    strand.strand_id, payload.expected_commit_id, strand.revision.commit_id
                )));
            }
            strand.stage = Some(payload.stage);
            strand.revision = revision.clone();
        }
        EventKind::StrandArchive => {
            let payload = event.as_strand_archive().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            if strand.lifecycle_state != "active" {
                return Err(ProjectionRejection::Precondition(
                    "invalid_lifecycle_state",
                    format!(
                        "Strand {} cannot be archived from '{}'",
                        strand.strand_id, strand.lifecycle_state
                    ),
                ));
            }
            if strand.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Strand {} expected_commit_id={} does not match current={}",
                    strand.strand_id, payload.expected_commit_id, strand.revision.commit_id
                )));
            }
            strand.lifecycle_state = "archived".to_owned();
            strand.revision = revision.clone();
        }
        EventKind::StrandRestore => {
            let payload = event.as_strand_restore().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            if strand.lifecycle_state != "archived" {
                return Err(ProjectionRejection::Precondition(
                    "invalid_lifecycle_state",
                    format!(
                        "Strand {} cannot be restored from '{}'",
                        strand.strand_id, strand.lifecycle_state
                    ),
                ));
            }
            if strand.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Strand {} expected_commit_id={} does not match current={}",
                    strand.strand_id, payload.expected_commit_id, strand.revision.commit_id
                )));
            }
            strand.lifecycle_state = "active".to_owned();
            strand.revision = revision.clone();
        }
        EventKind::StrandMove => {
            let payload = event.as_strand_move().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            strand.board_space_id = Some(payload.board_space_id);
            strand.container_space_id = payload.target_space_id;
            strand.placement_rank = payload.rank;
            strand.revision = revision.clone();
        }
        EventKind::StrandReorder => {
            let payload = event.as_strand_reorder().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let strand = snapshot
                .strands
                .get_mut(&payload.strand_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Strand {} does not exist", payload.strand_id),
                    )
                })?;
            strand.board_space_id = Some(payload.board_space_id);
            strand.container_space_id = Some(payload.space_id);
            strand.placement_rank = Some(payload.rank);
            strand.revision = revision.clone();
        }
        EventKind::MessageCreate => {
            let payload = event.as_message_create().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let message_id = MessageId::from_event_id(&event.event_id);
            if snapshot.messages.contains_key(&message_id) {
                return Err(ProjectionRejection::Precondition(
                    "duplicate_object",
                    format!("Message {message_id} already exists"),
                ));
            }
            if !snapshot.strands.contains_key(&payload.strand_id) {
                return Err(ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("target Strand {} does not exist", payload.strand_id),
                ));
            }
            let plaintext_body = payload.content.as_ref().map(|c| c.body.clone());
            let encrypted = payload.encrypted_content.is_some();
            snapshot.messages.insert(
                message_id.clone(),
                ProjectedMessageState {
                    message_id,
                    strand_id: payload.strand_id,
                    author: event.actor_id.clone(),
                    plaintext_body,
                    encrypted,
                    redacted: false,
                    revision_count: 0,
                    active_reactions: Vec::new(),
                    revision: revision.clone(),
                },
            );
        }
        EventKind::MessageRevise => {
            let payload = event.as_message_revise().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let msg = snapshot
                .messages
                .get_mut(&payload.message_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Message {} does not exist", payload.message_id),
                    )
                })?;
            if msg.redacted {
                return Err(ProjectionRejection::Precondition(
                    "message_already_redacted",
                    format!("Message {} has been redacted", msg.message_id),
                ));
            }
            if msg.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Message {} expected_commit_id={} does not match current={}",
                    msg.message_id, payload.expected_commit_id, msg.revision.commit_id
                )));
            }
            msg.plaintext_body = payload.content.as_ref().map(|c| c.body.clone());
            msg.encrypted = payload.encrypted_content.is_some();
            msg.revision_count = msg.revision_count.saturating_add(1);
            msg.revision = revision.clone();
        }
        EventKind::ReactionAdd => {
            let payload = event.as_reaction_add().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let msg_id = MessageId::new(payload.target_ref.as_str()).map_err(|err| {
                ProjectionRejection::Precondition("invalid_reaction_target", err.to_string())
            })?;
            let msg = snapshot.messages.get_mut(&msg_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Reaction target Message {msg_id} does not exist"),
                )
            })?;
            if !msg.active_reactions.contains(&payload.key) {
                msg.active_reactions.push(payload.key);
                msg.active_reactions.sort();
            }
        }
        EventKind::ReactionRemove => {
            let payload = event.as_reaction_remove().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let msg_id = MessageId::new(payload.target_ref.as_str()).map_err(|err| {
                ProjectionRejection::Precondition("invalid_reaction_target", err.to_string())
            })?;
            let msg = snapshot.messages.get_mut(&msg_id).ok_or_else(|| {
                ProjectionRejection::Precondition(
                    "target_not_found",
                    format!("Reaction target Message {msg_id} does not exist"),
                )
            })?;
            msg.active_reactions.retain(|entry| entry != &payload.key);
        }
        EventKind::MessageRedact => {
            let payload = event.as_message_redact().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let msg = snapshot
                .messages
                .get_mut(&payload.message_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Message {} does not exist", payload.message_id),
                    )
                })?;
            msg.redacted = true;
            msg.plaintext_body = None;
            msg.revision = revision.clone();
            snapshot
                .redacted_targets
                .insert(payload.message_id.to_string());
        }
        EventKind::Redaction => {
            let payload = event.as_redaction().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            snapshot
                .redacted_targets
                .insert(payload.target_ref.as_str().to_owned());
        }
        EventKind::RelationCreate => {
            let payload = event.as_relation_create().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let relation_id = RelationId::from_event_id(&event.event_id);
            if snapshot.relations.contains_key(&relation_id) {
                return Err(ProjectionRejection::Precondition(
                    "duplicate_object",
                    format!("Relation {relation_id} already exists"),
                ));
            }
            let kind_str = serde_json::to_value(&payload.relation.relation_kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| "related".to_owned());
            snapshot.relations.insert(
                relation_id.clone(),
                ProjectedRelationState {
                    relation_id,
                    relation_kind: kind_str,
                    lifecycle_state: "active".to_owned(),
                    revision: revision.clone(),
                },
            );
        }
        EventKind::RelationUpdate => {
            let payload = event.as_relation_update().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let rel = snapshot
                .relations
                .get_mut(&payload.relation_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Relation {} does not exist", payload.relation_id),
                    )
                })?;
            if rel.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Relation {} expected_commit_id={} does not match current={}",
                    rel.relation_id, payload.expected_commit_id, rel.revision.commit_id
                )));
            }
            rel.revision = revision.clone();
        }
        EventKind::RelationTombstone => {
            let payload = event.as_relation_tombstone().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let rel = snapshot
                .relations
                .get_mut(&payload.relation_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("Relation {} does not exist", payload.relation_id),
                    )
                })?;
            if rel.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "Relation {} expected_commit_id={} does not match current={}",
                    rel.relation_id, payload.expected_commit_id, rel.revision.commit_id
                )));
            }
            rel.lifecycle_state = "tombstoned".to_owned();
            rel.revision = revision.clone();
        }
        EventKind::CapabilityGrant => {
            let payload = event.as_capability_grant().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let grant_id = GrantId::from_event_id(&event.event_id);
            if snapshot.capabilities.contains_key(&grant_id) {
                return Err(ProjectionRejection::Precondition(
                    "duplicate_object",
                    format!("CapabilityGrant {grant_id} already exists"),
                ));
            }
            let grant_detail = materialize_capability_grant(&grant_id, &payload, event.created_at)
                .map_err(|err| ProjectionRejection::Precondition("schema_violation", err))?;
            let subject_summary = match &payload.grant.subject {
                CapabilitySubject::Actor(actor) => format!("actor:{actor:?}"),
                other => format!("{other:?}"),
            };
            let actions = payload
                .grant
                .actions
                .iter()
                .map(|a| a.as_str().to_owned())
                .collect();
            snapshot.capabilities.insert(
                grant_id.clone(),
                ProjectedCapabilityState {
                    grant_id,
                    issuer_id: payload.grant.issuer_id,
                    subject_summary,
                    actions,
                    active: true,
                    grant_detail,
                    revision: revision.clone(),
                },
            );
        }
        EventKind::CapabilityRevoke => {
            let payload = event.as_capability_revoke().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let cap = snapshot
                .capabilities
                .get_mut(&payload.grant_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("CapabilityGrant {} does not exist", payload.grant_id),
                    )
                })?;
            if !cap.active {
                return Err(ProjectionRejection::Precondition(
                    "grant_already_inactive",
                    format!("CapabilityGrant {} is already inactive", cap.grant_id),
                ));
            }
            if cap.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "CapabilityGrant {} expected_commit_id={} does not match current={}",
                    cap.grant_id, payload.expected_commit_id, cap.revision.commit_id
                )));
            }
            cap.active = false;
            cap.revision = revision.clone();
        }
        EventKind::CapabilityRelinquish => {
            let payload = event.as_capability_relinquish().map_err(|err| {
                ProjectionRejection::Precondition("schema_violation", err.to_string())
            })?;
            let cap = snapshot
                .capabilities
                .get_mut(&payload.grant_id)
                .ok_or_else(|| {
                    ProjectionRejection::Precondition(
                        "target_not_found",
                        format!("CapabilityGrant {} does not exist", payload.grant_id),
                    )
                })?;
            if !cap.active {
                return Err(ProjectionRejection::Precondition(
                    "grant_already_inactive",
                    format!("CapabilityGrant {} is already inactive", cap.grant_id),
                ));
            }
            if cap.revision.commit_id != payload.expected_commit_id {
                return Err(ProjectionRejection::CasConflict(format!(
                    "CapabilityGrant {} expected_commit_id={} does not match current={}",
                    cap.grant_id, payload.expected_commit_id, cap.revision.commit_id
                )));
            }
            cap.active = false;
            cap.revision = revision.clone();
        }
        _ => {
            // Non-core or auxiliary Event kinds validate through the 3-stage pipeline and advance
            // the stream head without mutating the core collaboration object tables.
        }
    }
    Ok(())
}

fn materialize_capability_grant(
    grant_id: &GrantId,
    payload: &CapabilityGrantPayload,
    created_at: Timestamp,
) -> std::result::Result<CapabilityGrant, String> {
    let mut doc = serde_json::to_value(&payload.grant).map_err(|err| err.to_string())?;
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| "grant create body must serialize to JSON object".to_owned())?;
    obj.insert("id".to_owned(), Value::String(grant_id.to_string()));
    if !obj.contains_key("created_at") {
        let ts_val = serde_json::to_value(arkret_canonical::format_timestamp_canonical(created_at))
            .map_err(|err| err.to_string())?;
        obj.insert("created_at".to_owned(), ts_val);
    }
    serde_json::from_value::<CapabilityGrant>(doc).map_err(|err| err.to_string())
}

fn patch_op_optional_string(op: &PatchOp) -> Option<String> {
    let serialized = serde_json::to_value(op).ok()?;
    let op_name = serialized.get("$op")?.as_str()?;
    match op_name {
        "set" => serialized
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_owned),
        "unset" => None,
        _ => None,
    }
}

fn parse_event_key_map(node: Option<&Value>) -> Result<BTreeMap<String, PublicKeyMaterial>> {
    let mut out = BTreeMap::new();
    let Some(node) = node else {
        return Ok(out);
    };
    let obj = node.as_object().ok_or_else(|| {
        ValidatorError::Protocol("event_public_keys must be a JSON object".to_owned())
    })?;
    for (method, val) in obj {
        let key = if let Some(s) = val.as_str() {
            parse_public_key_argument(s)?
        } else if val.is_object() {
            let material = PublicKeyMaterial::Jwk { value: val.clone() };
            material.ed25519_bytes()?;
            material
        } else {
            return Err(ValidatorError::Protocol(format!(
                "event_public_keys entry for '{method}' must be string or JWK object"
            )));
        };
        out.insert(method.clone(), key);
    }
    Ok(out)
}

/// Replay a reducer transcript JSON document (`replay-reducer` subcommand).
///
/// Supported JSON shapes:
/// - Array of `{ "event": <Event>, "commit": <StreamCommit|null> }`, or
/// - Closed object `{ "steps": [...], "authority_public_keys": {...},
///   "default_authority_public_key": "...", "event_public_keys": {...}, "default_event_public_key":
///   "...", "initial_anchors": [...], "allow_published_fixture_material": bool }`.
pub fn replay_reducer_transcript_json(
    spec_artifacts_dir: &Path,
    raw_bytes: &[u8],
) -> Result<ReducerReplaySummary> {
    let verifier = ReferenceEventVerifier::from_spec_artifacts(spec_artifacts_dir)?;
    let schema_registry = verifier.schema_registry().clone();
    let document = parse_strict_json_document(raw_bytes)?;

    let (
        steps_array,
        authority_keys,
        default_authority_key,
        event_keys,
        default_event_key,
        anchors,
        allow_fixture_material,
    ) = if let Some(arr) = document.as_array() {
        (
            arr.clone(),
            RealmAuthorityKeyMap::new(),
            None,
            BTreeMap::new(),
            None,
            Vec::new(),
            false,
        )
    } else {
        let obj = ensure_closed_object(
            &document,
            "reducer_transcript",
            &[
                "steps",
                "authority_public_keys",
                "default_authority_public_key",
                "event_public_keys",
                "default_event_public_key",
                "initial_anchors",
                "allow_published_fixture_material",
            ],
        )?;
        let steps = obj
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ValidatorError::Protocol("reducer_transcript.steps must be a JSON array".to_owned())
            })?
            .clone();
        let auth_keys = parse_key_directory_map(obj.get("authority_public_keys"))?;
        let def_auth = match obj.get("default_authority_public_key") {
            Some(v) => Some(parse_public_key_argument(v.as_str().ok_or_else(|| {
                ValidatorError::Protocol("default_authority_public_key must be a string".into())
            })?)?),
            None => None,
        };
        let ev_keys = parse_event_key_map(obj.get("event_public_keys"))?;
        let def_ev = match obj.get("default_event_public_key") {
            Some(v) => Some(parse_public_key_argument(v.as_str().ok_or_else(|| {
                ValidatorError::Protocol("default_event_public_key must be a string".into())
            })?)?),
            None => None,
        };
        let anchors = match obj.get("initial_anchors") {
            Some(v) => serde_json::from_value::<Vec<InitialStreamAnchor>>(v.clone())?,
            None => Vec::new(),
        };
        let allow_fixture = obj
            .get("allow_published_fixture_material")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        (
            steps,
            auth_keys,
            def_auth,
            ev_keys,
            def_ev,
            anchors,
            allow_fixture,
        )
    };

    let mut observer = ReferenceStreamCommitObserver::new(authority_keys, default_authority_key)
        .with_schema_registry(schema_registry);
    for anchor in anchors {
        observer.install_initial_anchor(anchor)?;
    }

    let mut reducer = ReferenceCoreReducer::new(verifier, observer)
        .with_event_keys(event_keys, default_event_key)
        .with_allow_published_fixture_material(allow_fixture_material);

    let mut outcomes = Vec::with_capacity(steps_array.len());
    for (idx, step_doc) in steps_array.iter().enumerate() {
        let step_obj = ensure_closed_object(step_doc, "reducer_step", &["event", "commit"])?;
        let event_doc = step_obj.get("event").ok_or_else(|| {
            ValidatorError::Protocol(format!("reducer_step[{idx}] is missing 'event'"))
        })?;
        let commit_doc = match step_obj.get("commit") {
            None | Some(Value::Null) => None,
            Some(other) => Some(other),
        };
        let outcome = reducer.apply_step(idx, event_doc, commit_doc)?;
        outcomes.push(outcome);
    }

    reducer.into_summary(outcomes)
}
