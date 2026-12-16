//! Exact, non-enumerating watch current read from the governing Station.

use arkret_wire::{ActorId, CurrentRevision, StrandId};
use serde::{Deserialize, Serialize};

use crate::events_payloads::strand::StrandWatchExpectedValue;

/// Closed selector returned with both watch-current outcome branches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandWatchCurrentSelector {
    pub kind: StrandWatchSelectorKind,
    pub strand_id: StrandId,
    pub watcher_actor_id: ActorId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrandWatchSelectorKind {
    StrandWatch,
}

/// A written watch cell has a revision even when it was cleared to `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentStrandWatch {
    pub selector: StrandWatchCurrentSelector,
    pub revision: CurrentRevision,
    /// Required on the wire, including when explicitly cleared to JSON `null`.
    pub value: StrandWatchValue,
}

/// Unlike `Option<T>`, this field does not silently accept an omitted `value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StrandWatchValue {
    Set(StrandWatchExpectedValue),
    Cleared(()),
}

impl StrandWatchValue {
    pub const fn as_option(&self) -> Option<&StrandWatchExpectedValue> {
        match self {
            Self::Set(value) => Some(value),
            Self::Cleared(()) => None,
        }
    }
}
