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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmSnapshotPurpose"))
)]
pub enum RealmSnapshotPurpose {
    FullRecovery,
    StreamHistory,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmSnapshotHistoryBasis"))
)]
pub struct RealmSnapshotHistoryBasis {
    pub account_id: AccountId,
    pub stream_ref: StreamRef,
    /// Derived from the matching signed visible stream head.
    #[serde(skip)]
    pub anchor_position: u64,
    #[serde(skip)]
    pub anchor_commit_ref: StreamCommitId,
    pub accepted_dependency_refs: Vec<CommittedEventRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSnapshotHistoryBasisWire {
    account_id: AccountId,
    pub stream_ref: StreamRef,
    accepted_dependency_refs: Vec<CommittedEventRef>,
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
    #[serde(rename = "snapshot_kind")]
    pub purpose: RealmSnapshotPurpose,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub history_basis: Option<RealmSnapshotHistoryBasis>,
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
    #[serde(rename = "snapshot_kind")]
    purpose: RealmSnapshotPurpose,
    #[serde(skip_serializing_if = "Option::is_none")]
    history_basis: Option<&'a RealmSnapshotHistoryBasis>,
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
            purpose: self.purpose,
            history_basis: self.history_basis.as_ref(),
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
pub struct SnapshotManifest {
    pub snapshot_id: RealmSnapshotId,
    pub realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(rename = "snapshot_kind")]
    pub purpose: RealmSnapshotPurpose,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub history_basis: Option<RealmSnapshotHistoryBasisWire>,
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
        let history_basis = wire
            .history_basis
            .map(|basis| {
                let mut matches = wire
                    .visible_stream_heads
                    .iter()
                    .filter(|head| head.stream_ref == basis.stream_ref);
                let head = matches.next().ok_or_else(|| {
                    WireError::Protocol("snapshot omits its history stream head".into())
                })?;
                if matches.next().is_some() {
                    return Err(WireError::Protocol(
                        "snapshot repeats its history stream head".into(),
                    ));
                }
                Ok(RealmSnapshotHistoryBasis {
                    account_id: basis.account_id,
                    stream_ref: basis.stream_ref,
                    anchor_position: head.stream_position,
                    anchor_commit_ref: head.commit_id.clone(),
                    accepted_dependency_refs: basis.accepted_dependency_refs,
                })
            })
            .transpose()?;
        Ok(RealmStateSnapshot {
            snapshot_id: wire.snapshot_id,
            realm_id: wire.realm_id,
            governance_generation: wire.governance_generation,
            purpose: wire.purpose,
            history_basis,
            visible_stream_heads: wire.visible_stream_heads,
            current_state_entries,
            retention_and_history_floor: wire.retention_and_history_floor,
            created_at: wire.created_at,
            signature: wire.signature,
        })
    }
}

impl RealmStateSnapshot {
    /// Bind the signed manifest to the authenticated, visible stream set
    /// at the original cut. The private Realm is independent of its source.
    pub fn validate_visible_streams(
        &self,
        private: bool,
        visible: &std::collections::BTreeSet<StreamRef>,
    ) -> Result<()> {
        self.validate_purpose()?;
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

    pub fn require_full_recovery(&self) -> Result<()> {
        self.validate_purpose()?;
        if self.purpose != RealmSnapshotPurpose::FullRecovery {
            return Err(WireError::Protocol(
                "historical basis cannot replace current state".into(),
            ));
        }
        Ok(())
    }

    /// Validate signed purpose, exact selector coverage and dependency closure.
    /// Source completeness at the declared cut remains the governor's duty.
    pub fn validate_purpose(&self) -> Result<()> {
        let reject = || WireError::Protocol("snapshot purpose or history coverage mismatch".into());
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
        let basis = match (&self.purpose, &self.history_basis) {
            (RealmSnapshotPurpose::FullRecovery, None)
                if unique_heads.contains(&StreamRef::Realm {
                    realm_id: self.realm_id.clone(),
                }) && (!self.current_state_entries.iter().any(|entry| {
                    matches!(
                        entry,
                        CurrentState::Value {
                            selector: CurrentSelector::Sidecar { .. },
                            ..
                        }
                    )
                }) || unique_heads.len() == 1)
                    && self
                        .visible_stream_heads
                        .iter()
                        .all(|head| head.stream_ref.realm_id() == Some(&self.realm_id))
                    && self
                        .retention_and_history_floor
                        .stream_floors
                        .iter()
                        .all(|floor| floor.stream_ref.realm_id() == Some(&self.realm_id)) =>
            {
                return Ok(());
            }
            (RealmSnapshotPurpose::StreamHistory, Some(basis)) => basis,
            _ => return Err(reject()),
        };
        basis.account_id.validate()?;
        if basis.stream_ref.realm_id() != Some(&self.realm_id) {
            return Err(reject());
        }
        let target = self
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == basis.stream_ref)
            .ok_or_else(reject)?;
        if target.stream_position != basis.anchor_position
            || target.commit_id != basis.anchor_commit_ref
        {
            return Err(reject());
        }
        let streams = std::collections::BTreeSet::from([basis.stream_ref.clone()]);
        let private = self.current_state_entries.iter().any(|entry| matches!(entry,
            CurrentState::Value { selector: CurrentSelector::Sidecar { .. }, .. })
            || matches!(entry, CurrentState::Value {value,..} if value["schema"] == crate::SchemaId::SIDECAR_V1));
        match &basis.stream_ref {
            StreamRef::Realm { .. } if !private && basis.accepted_dependency_refs.is_empty() => {}
            StreamRef::Realm { .. } if private => {
                let (create_ref, value) = self.sidecar_history_definition()?;
                let controller: AccountId =
                    serde_json::from_value(value["controller_account_id"].clone())?;
                controller.validate()?;
                if controller.station_id != basis.account_id.station_id {
                    return Err(reject());
                }
                if create_ref.stream_position == basis.anchor_position
                    && create_ref.commit_id != basis.anchor_commit_ref
                {
                    return Err(reject());
                }
            }
            _ => return Err(reject()),
        }
        let mut seen = std::collections::BTreeSet::new();
        for row in &self.current_state_entries {
            let CurrentState::Value {
                selector, revision, ..
            } = row;
            if !seen.insert(crate::canonical::canonical_json_bytes(selector)?) {
                return Err(reject());
            }
            match (&basis.stream_ref, selector) {
                (
                    StreamRef::Realm { realm_id },
                    CurrentSelector::Sidecar {
                        realm_id: sidecar_realm_id,
                    },
                ) if realm_id == sidecar_realm_id => {}
                (_, CurrentSelector::Sidecar { .. }) => return Err(reject()),
                (_, CurrentSelector::MemberState { .. }) if private => {
                    return Err(reject());
                }
                _ if revision.stream_position < basis.anchor_position
                    || (revision.stream_position == basis.anchor_position
                        && revision.commit_id == basis.anchor_commit_ref) => {}
                _ => return Err(reject()),
            }
        }
        let heads: std::collections::BTreeSet<_> = self
            .visible_stream_heads
            .iter()
            .map(|head| head.stream_ref.clone())
            .collect();
        let floors: std::collections::BTreeSet<_> = self
            .retention_and_history_floor
            .stream_floors
            .iter()
            .map(|floor| floor.stream_ref.clone())
            .collect();
        if heads != streams
            || floors != streams
            || heads.len() != self.visible_stream_heads.len()
            || floors.len() != self.retention_and_history_floor.stream_floors.len()
            || self
                .retention_and_history_floor
                .stream_floors
                .iter()
                .any(|floor| {
                    floor.stream_ref == basis.stream_ref
                        && floor.oldest_position > basis.anchor_position
                })
        {
            return Err(reject());
        }
        Ok(())
    }

    /// Locate the exact definition row and its single accepted creation reference.
    /// Use validate_purpose for the full signed window, including recipient coverage.
    pub fn sidecar_history_definition(&self) -> Result<(CommittedEventRef, &Value)> {
        let reject = || WireError::Protocol("invalid personal Sidecar creation dependency".into());
        let basis = self.history_basis.as_ref().ok_or_else(reject)?;
        let StreamRef::Realm { realm_id } = &basis.stream_ref else {
            return Err(reject());
        };
        if !basis.accepted_dependency_refs.is_empty() {
            return Err(reject());
        }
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
            || detached_signature_service_id(&self.signature)? != basis.account_id.station_id
            || revision.stream_position != 0
        {
            return Err(reject());
        }
        let reference = CommittedEventRef {
            event_id: realm_id.event_id(),
            stream_ref: basis.stream_ref.clone(),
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
