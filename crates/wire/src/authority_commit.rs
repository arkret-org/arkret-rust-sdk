//! Single-authority commit-log wire types.
//!
//! A Realm and each Sidecar own separate linear streams. There
//! is deliberately no Realm-global position or ordering across those streams.

use arkret_canonical::Timestamp;
use arkret_identifiers::{
    ActorProfileId, AppletId, CallId, CallRecordingId, Did, DidCoreId, EventId, GrantId, Hash,
    InviteId, KeypackageClaimId, MessageId, MlsWelcomeDeliveryId, PolicyId,
    RealmAuthorityHandoffId, RealmId, RealmSnapshotId, RelationId, SpaceId, StrandId,
    StreamCommitId,
};
use jiff::SignedDuration;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    AccountId, AccountabilityScopeSet, ActorId, AgentKeyId, Base64UrlString, CapabilityActionId,
    DeviceId, DidUrl, Event, HistoryAccess, Hlc, MimiRoomUri, ReadCursorScope, Result, ScopeRef,
    WireError,
};

mod stream;
pub use stream::*;
mod organization_genesis;
pub use organization_genesis::*;
mod realm_authority;
pub use realm_authority::*;
mod snapshot_pages;
pub use snapshot_pages::*;
mod snapshots;
pub use snapshots::*;
mod admission;
pub use admission::*;
mod current_state;
pub use current_state::*;
mod reads;
pub use reads::*;

// Absent legacy fields are distinct from an explicit wire-null digest.
fn deserialize_optional_original_digest<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Hash>, D::Error> {
    Hash::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests;

include!("generated/authority_commit_contracts.rs");
