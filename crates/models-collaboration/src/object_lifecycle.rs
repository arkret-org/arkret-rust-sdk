//! Object lifecycle event payloads and cell-subject helpers.
//!
//! The `arkret` umbrella re-exports these owner-defined shapes at its root.

use arkret_canonical::Timestamp;
use arkret_wire::{SemanticRef, SpaceId, StreamCommitId};
use serde::{Deserialize, Serialize};

// ── Space lifecycle payloads ────────────────────────────────────────────

/// Typed payload for `ak.space.archive` and `ak.space.restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceStateTransitionPayload {
    pub space_id: SpaceId,
    pub expected_commit_id: StreamCommitId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub effective_at: Option<Timestamp>,
}

/// Typed payload for `ak.space.tombstone`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceObjectTombstonePayload {
    pub space_id: SpaceId,
    pub expected_commit_id: StreamCommitId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub replacement_space_id: Option<SpaceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub replacement_event_id: Option<SemanticRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub effective_at: Option<Timestamp>,
}
