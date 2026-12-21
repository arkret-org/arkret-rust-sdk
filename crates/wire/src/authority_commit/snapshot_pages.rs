//! Signed manifest paging and checked assembly.
use super::*;

/// Page entries stay in their compact wire form until the manifest has been checked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPage {
    pub snapshot_id: RealmSnapshotId,
    pub page_index: u16,
    pub entries: Vec<CurrentState>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFirst {
    pub manifest: SnapshotManifest,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub page: Option<SnapshotPage>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
}

pub(super) fn invalid_page() -> WireError {
    WireError::Protocol("invalid snapshot identity, pagination, order or digest".into())
}

pub const SNAPSHOT_PAGE_BYTES: usize = 4_194_304;
pub const SNAPSHOT_MAX_PAGES: usize = 4096;
pub const LIVE_CALL_WEIGHT: u64 = 9_428_579;
pub const NORMAL_STATE_WEIGHT: u64 = 1984 * 4_194_303;
pub const MAX_STATE_WEIGHT: u64 = 2048 * 4_194_303;

pub fn snapshot_weight(ordinary: u64, calls: u8, private: bool) -> Result<u64> {
    if calls > 16 {
        return Err(invalid_page());
    }
    ordinary
        .checked_add(u64::from(calls) * LIVE_CALL_WEIGHT)
        .and_then(|w| w.checked_add(if private { 0 } else { 3 * 1_048_577 }))
        .filter(|w| *w <= MAX_STATE_WEIGHT)
        .ok_or_else(invalid_page)
}

fn row_size(row: &CurrentState) -> Result<usize> {
    let CurrentState::Value { selector, .. } = row;
    let limit = match selector {
        CurrentSelector::MessageRevision { .. } => return Err(invalid_page()),
        CurrentSelector::CallRoster { .. } | CurrentSelector::CallModeration { .. } => 4_190_000,
        _ => 1_048_576,
    };
    let size = crate::canonical::canonical_json_bytes(row)?.len();
    if size > limit {
        return Err(invalid_page());
    }
    Ok(size)
}

pub(super) fn page_hash(entries: &[CurrentState]) -> Result<Hash> {
    Ok(Hash::new(arkret_canonical::canonical_sha256(&entries)?)?)
}

impl RealmStateSnapshot {
    /// Caller supplies rows in their authenticated source order.
    pub fn compact_pages(&self) -> Result<Vec<Vec<CurrentState>>> {
        let mut pages = Vec::new();
        let mut rows = Vec::new();
        let mut bytes = 1;
        for entry in &self.current_state_entries {
            let compact = entry.compact_for_realm(&self.realm_id)?;
            let weight = row_size(&compact)? + 1;
            if bytes + weight > SNAPSHOT_PAGE_BYTES {
                pages.push(std::mem::take(&mut rows));
                if pages.len() >= SNAPSHOT_MAX_PAGES {
                    return Err(invalid_page());
                }
                bytes = 1;
            }
            bytes += weight;
            rows.push(compact);
        }
        pages.push(rows);
        Ok(pages)
    }
}

/// Assembly verifies page commitments. Authority signature and freshness must still
/// be verified by the consuming identity layer before installation.
pub struct SnapshotAssembly {
    manifest: SnapshotManifest,
    rows: Vec<CurrentState>,
    index: usize,
    previous_size: usize,
    previous_key: Option<(Vec<u8>, String, Vec<u8>)>,
    cursor: Option<String>,
}

impl SnapshotFirst {
    pub fn start(self) -> Result<SnapshotAssembly> {
        if self.page.is_some() == self.next_cursor.is_some() {
            return Err(invalid_page());
        }
        let mut assembly = SnapshotAssembly::new(self.manifest)?;
        assembly.cursor = self.next_cursor;
        if let Some(page) = self.page {
            assembly.push(page)?;
        }
        Ok(assembly)
    }
}

impl SnapshotAssembly {
    fn new(m: SnapshotManifest) -> Result<Self> {
        if !(1..=SNAPSHOT_MAX_PAGES).contains(&m.page_digests.len()) {
            return Err(invalid_page());
        }
        let core = crate::canonical::unsigned_value(&m, &["snapshot_id", "signature"])?;
        let id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            crate::canonical::canonical_json_bytes(&core)?,
        ));
        if m.snapshot_id != id {
            return Err(invalid_page());
        }
        Ok(Self {
            manifest: m,
            rows: Vec::new(),
            index: 0,
            previous_size: 0,
            previous_key: None,
            cursor: None,
        })
    }
    pub fn continuation(&self) -> Result<Option<(&RealmSnapshotId, &str)>> {
        match self.cursor.as_deref() {
            Some(c)
                if c.strip_prefix("ak:cursor:").is_some_and(|s| {
                    (1..=5462).contains(&s.len())
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                }) =>
            {
                Ok(Some((&self.manifest.snapshot_id, c)))
            }
            None if self.index == self.manifest.page_digests.len() => Ok(None),
            _ => Err(invalid_page()),
        }
    }

    pub fn push(&mut self, page: SnapshotPage) -> Result<()> {
        if page.next_cursor.is_some() != (self.index + 1 < self.manifest.page_digests.len()) {
            return Err(invalid_page());
        }
        self.accept_entries(
            &page.snapshot_id,
            usize::from(page.page_index),
            page.entries,
        )?;
        self.cursor = page.next_cursor;
        Ok(())
    }

    fn accept_entries(
        &mut self,
        id: &RealmSnapshotId,
        index: usize,
        entries: Vec<CurrentState>,
    ) -> Result<()> {
        let m = &self.manifest;
        let size = crate::canonical::canonical_json_bytes(&entries)?.len();
        if id != &m.snapshot_id
            || index != self.index
            || size > SNAPSHOT_PAGE_BYTES
            || m.page_digests.get(self.index) != Some(&page_hash(&entries)?)
            || (entries.is_empty() && (m.total_entry_count != 0 || m.page_digests.len() != 1))
            || (self.rows.len() + entries.len()) as u64 > m.total_entry_count
        {
            return Err(invalid_page());
        }
        let mut key = self.previous_key.clone();
        let mut batch = Vec::new();
        for (i, row) in entries.into_iter().enumerate() {
            let len = row_size(&row)?;
            if i == 0 && self.index > 0 && self.previous_size + 1 + len <= SNAPSHOT_PAGE_BYTES {
                return Err(invalid_page());
            }
            let CurrentState::Value {
                selector, revision, ..
            } = &row;
            let sel = serde_json::to_value(selector)?;
            let kind = sel["kind"].as_str().ok_or_else(invalid_page)?;
            let stream = if let Some(basis) = &m.history_basis {
                basis.stream_ref.clone()
            } else if kind.starts_with("realm_actor_") {
                StreamRef::RealmControl {
                    realm_id: m.realm_id.clone(),
                }
            } else {
                StreamRef::Realm {
                    realm_id: m.realm_id.clone(),
                }
            };
            let head = m
                .visible_stream_heads
                .iter()
                .find(|h| h.stream_ref == stream)
                .ok_or_else(invalid_page)?;
            if revision.stream_position > head.stream_position
                || (revision.stream_position == head.stream_position
                    && revision.commit_id != head.commit_id)
            {
                return Err(invalid_page());
            }
            let next = (
                crate::canonical::canonical_json_bytes(&stream)?,
                kind.to_owned(),
                crate::canonical::canonical_json_bytes(&sel)?,
            );
            if key.as_ref().is_some_and(|last| last >= &next) {
                return Err(invalid_page());
            }
            key = Some(next);
            batch.push(row.materialize_for_realm(&m.realm_id)?);
        }
        self.rows.extend(batch);
        self.previous_key = key;
        self.index += 1;
        self.previous_size = size;
        Ok(())
    }

    pub fn finish(self) -> Result<RealmStateSnapshot> {
        if self.continuation()?.is_some()
            || self.rows.len() as u64 != self.manifest.total_entry_count
        {
            return Err(invalid_page());
        }
        let snapshot = self.manifest.assemble(self.rows)?;
        snapshot.validate_purpose()?;
        Ok(snapshot)
    }
}

/// Local durable storage only. An assembled snapshot must preserve all committed
/// pages across a restart. This envelope is never sent to a peer.
pub mod stored_snapshot {
    use super::*;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Stored {
        manifest: SnapshotManifest,
        pages: Vec<Vec<CurrentState>>,
    }

    pub fn serialize<S: Serializer>(
        snapshot: &RealmStateSnapshot,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("manifest", snapshot)?;
        map.serialize_entry(
            "pages",
            &snapshot
                .compact_pages()
                .map_err(serde::ser::Error::custom)?,
        )?;
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<RealmStateSnapshot, D::Error> {
        let Stored { manifest, pages } = Stored::deserialize(deserializer)?;
        restore(manifest, pages).map_err(serde::de::Error::custom)
    }

    fn restore(
        manifest: SnapshotManifest,
        pages: Vec<Vec<CurrentState>>,
    ) -> Result<RealmStateSnapshot> {
        if pages.len() != manifest.page_digests.len() {
            return Err(invalid_page());
        }
        let id = manifest.snapshot_id.clone();
        let mut assembly = SnapshotAssembly::new(manifest)?;
        for (index, entries) in pages.into_iter().enumerate() {
            assembly.accept_entries(&id, index, entries)?;
        }
        assembly.finish()
    }
}
