//! Audit access event payload.

use arkret_canonical::Timestamp;
use arkret_wire::{ActorId, EventId, NonEmptyString, ObjectRef};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAccessedKind {
    #[serde(rename = "e2ee_late_recovery")]
    E2EELateRecovery,
    PolicyAuditRead,
    Other,
}

include!("generated/audit_contracts.rs");
