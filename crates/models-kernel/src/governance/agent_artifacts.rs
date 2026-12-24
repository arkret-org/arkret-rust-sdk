//! Agent lifecycle schema artifact leaf shapes (public keys, grant
//! snapshots, key-authorization state, payload signatures).
//!
//! `KeyState` stays in the `arkret` umbrella because it binds the agent
//! lifecycle/scope enums (`AgentLifecycleState`, `AgentRuntimeState`,
//! Agent lifecycle types) that remain core-resident.

use arkret_canonical::Timestamp;
use arkret_wire::{Base64UrlString, DidUrl, EventId, GrantId, Hash, NonEmptyString, RealmId};
use serde::{Deserialize, Serialize};

include!("generated/agent_artifacts_contracts.rs");
