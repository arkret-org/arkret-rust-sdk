//! Snapshots contracts within the authority commit wire domain.

use super::snapshot_pages::{invalid_page, page_hash};
use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.StreamHistoryFloor"))
)]
pub struct StreamHistoryFloor {
    pub stream_ref: StreamRef,
    pub oldest_position: u64,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RetentionAndHistoryFloor"))
)]
pub struct RetentionAndHistoryFloor {
    pub history_access: HistoryAccess,
    pub stream_floors: Vec<StreamHistoryFloor>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "SnapshotManifest")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmStateSnapshot"))
)]
pub struct RealmStateSnapshot {
    pub snapshot_id: RealmSnapshotId,
    pub realm_id: RealmId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub visible_stream_heads: Vec<CommitStreamHead>,
    pub current_state_entries: Vec<CurrentState>,
    pub retention_and_history_floor: RetentionAndHistoryFloor,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub signature: DetachedObjectSignature,
}

// Keep the signed wire projection confined to the enclosing Realm context.
#[derive(Serialize)]
struct RealmStateSnapshotSerialization<'a> {
    snapshot_id: &'a RealmSnapshotId,
    realm_id: &'a RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    governance_generation: u64,
    visible_stream_heads: &'a [CommitStreamHead],
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    total_entry_count: u64,
    page_digests: Vec<Hash>,
    retention_and_history_floor: &'a RetentionAndHistoryFloor,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    created_at: Timestamp,
    signature: &'a DetachedObjectSignature,
}

impl Serialize for RealmStateSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let pages = self.compact_pages().map_err(serde::ser::Error::custom)?;
        let page_digests = pages
            .iter()
            .map(|p| page_hash(p))
            .collect::<Result<Vec<_>>>()
            .map_err(serde::ser::Error::custom)?;
        RealmStateSnapshotSerialization {
            snapshot_id: &self.snapshot_id,
            realm_id: &self.realm_id,
            governance_generation: self.governance_generation,
            visible_stream_heads: &self.visible_stream_heads,
            total_entry_count: self.current_state_entries.len() as u64,
            page_digests,
            retention_and_history_floor: &self.retention_and_history_floor,
            created_at: self.created_at,
            signature: &self.signature,
        }
        .serialize(serializer)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SnapshotManifest {
    pub snapshot_id: RealmSnapshotId,
    pub realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub visible_stream_heads: Vec<CommitStreamHead>,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub total_entry_count: u64,
    pub page_digests: Vec<Hash>,
    pub retention_and_history_floor: RetentionAndHistoryFloor,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub signature: DetachedObjectSignature,
}

impl TryFrom<SnapshotManifest> for RealmStateSnapshot {
    type Error = WireError;

    fn try_from(wire: SnapshotManifest) -> Result<Self> {
        if wire.total_entry_count != 0 || wire.page_digests != [page_hash(&[])?] {
            return Err(invalid_page());
        }
        wire.assemble(Vec::new())
    }
}

impl SnapshotManifest {
    pub(super) fn assemble(
        self,
        current_state_entries: Vec<CurrentState>,
    ) -> Result<RealmStateSnapshot> {
        let wire = self;
        Ok(RealmStateSnapshot {
            snapshot_id: wire.snapshot_id,
            realm_id: wire.realm_id,
            governance_generation: wire.governance_generation,
            visible_stream_heads: wire.visible_stream_heads,
            current_state_entries,
            retention_and_history_floor: wire.retention_and_history_floor,
            created_at: wire.created_at,
            signature: wire.signature,
        })
    }
}

impl RealmStateSnapshot {
    /// The signed projection sent during handoff. Pages are checked against the imported cut.
    pub fn manifest(&self) -> Result<SnapshotManifest> {
        Ok(serde_json::from_value(serde_json::to_value(self)?)?)
    }

    /// Bind the signed manifest to the authenticated, visible stream set
    /// at the original cut. The private Realm is independent of its source.
    pub fn validate_visible_streams(
        &self,
        private: bool,
        visible: &std::collections::BTreeSet<StreamRef>,
    ) -> Result<()> {
        self.validate_coverage()?;
        let own = StreamRef::Realm {
            realm_id: self.realm_id.clone(),
        };
        if !visible.contains(&own)
            || (private && visible.len() != 1)
            || self.visible_stream_heads.len() != visible.len()
            || self
                .visible_stream_heads
                .iter()
                .any(|head| !visible.contains(&head.stream_ref))
        {
            return Err(WireError::Protocol(
                "snapshot stream set does not match authorized cut".into(),
            ));
        }
        Ok(())
    }

    /// Check the complete current snapshot against its signed stream coverage.
    pub fn validate_coverage(&self) -> Result<()> {
        self.validate_management_slots()?;
        let reject = || WireError::Protocol("invalid current snapshot coverage".into());
        let mut unique_heads = std::collections::BTreeSet::new();
        let mut unique_floors = std::collections::BTreeSet::new();
        if self
            .visible_stream_heads
            .iter()
            .any(|h| !unique_heads.insert(&h.stream_ref))
            || self
                .retention_and_history_floor
                .stream_floors
                .iter()
                .any(|f| !unique_floors.insert(&f.stream_ref))
        {
            return Err(reject());
        }
        if self.current_state_entries.iter().any(|entry| {
            matches!(
                entry,
                CurrentState::Value {
                    selector: CurrentSelector::MessageRevision { .. },
                    ..
                }
            )
        }) {
            return Err(reject());
        }
        let realm = StreamRef::Realm {
            realm_id: self.realm_id.clone(),
        };
        if !unique_heads.contains(&realm)
            || unique_heads != unique_floors
            || unique_heads
                .iter()
                .any(|stream| stream.realm_id() != Some(&self.realm_id))
            || self
                .retention_and_history_floor
                .stream_floors
                .iter()
                .any(|floor| {
                    self.visible_stream_heads
                        .iter()
                        .find(|h| h.stream_ref == floor.stream_ref)
                        .is_none_or(|h| floor.oldest_position > h.stream_position)
                })
        {
            return Err(reject());
        }
        if self.current_state_entries.iter().any(|row| {
            matches!(
                row,
                CurrentState::Value {
                    selector: CurrentSelector::Sidecar { .. },
                    ..
                }
            )
        }) {
            if unique_heads.len() != 1 {
                return Err(reject());
            }
            self.sidecar_history_definition()?;
        }
        Ok(())
    }

    /// Permanent IDs per Realm and family, including expired and allow-only policies.
    pub const MANAGEMENT_POLICY_SLOTS: usize = 6;

    pub(super) fn validate_management_slots(&self) -> Result<()> {
        let mut ids = std::collections::BTreeSet::new();
        let mut agent = 0;
        let mut applet = 0;
        for row in &self.current_state_entries {
            let CurrentState::Value {
                selector: CurrentSelector::Policy { policy_id },
                value,
                ..
            } = row
            else {
                continue;
            };
            let count = match value.get("policy_kind").and_then(|kind| kind.as_str()) {
                Some("agent") => &mut agent,
                Some("applet") => &mut applet,
                _ => continue,
            };
            *count += 1;
            if *count > Self::MANAGEMENT_POLICY_SLOTS || !ids.insert(policy_id) {
                return Err(WireError::Protocol(
                    "invalid management policy slots".into(),
                ));
            }
        }
        Ok(())
    }

    /// Locate the exact definition row and its single accepted creation reference.
    /// Use validate_purpose for the full signed window, including recipient coverage.
    pub fn sidecar_history_definition(&self) -> Result<(CommittedEventRef, &Value)> {
        let reject = || WireError::Protocol("invalid personal Sidecar creation dependency".into());
        let realm_id = &self.realm_id;
        let CurrentState::Value { revision, value, .. } = self.current_state_entries.iter()
            .find(|row| matches!(row, CurrentState::Value { selector: CurrentSelector::Sidecar { realm_id: found }, .. } if found == realm_id))
            .ok_or_else(reject)?;
        if value["state"].as_str() != Some("active")
            || value["schema"].as_str() != Some(crate::SchemaId::SIDECAR_V1)
            || value["id"].as_str() != Some(realm_id.as_str())
            || Some(&self.realm_id) != Some(realm_id)
            || value["source_realm_id"]
                .as_str()
                .and_then(|id| RealmId::new(id.to_owned()).ok())
                .is_none()
            || self.governance_generation != 0
            || detached_signature_service_id(&self.signature)?.as_str()
                != value["controller_account_id"]["station_id"]
                    .as_str()
                    .ok_or_else(reject)?
            || revision.stream_position != 0
        {
            return Err(reject());
        }
        let reference = CommittedEventRef {
            event_id: realm_id.event_id(),
            stream_ref: StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            commit_id: revision.commit_id.clone(),
            stream_position: revision.stream_position,
        };
        Ok((reference, value))
    }
}

impl RealmStateSnapshot {
    /// Current join revision for this exact Realm and complete actor identity.
    pub fn active_realm_member_revision(&self, member: &ActorId) -> Option<CurrentRevision> {
        self.current_state_entries
            .iter()
            .find_map(|entry| entry.active_realm_member_revision(&self.realm_id, member))
    }
}
