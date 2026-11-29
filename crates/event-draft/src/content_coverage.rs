//! Rebuild PCR coverage from disclosed originals at an independently authenticated cut.

use std::collections::BTreeSet;

use arkret_models_collaboration::events_payloads::RealmPurpose;
use arkret_models_crypto::{
    ContentCoverageEntry, ContentCoveragePage, EncryptedEnvelopeEncryptionContext,
};
use arkret_wire::{
    BlobRef, CommittedEventFullView, CommittedEventRef, Event, EventId, EventKind, Hash, RealmId,
    Result, ScopeRef, WireError,
};

use crate::{EventContentEnvelopesExt as _, EventPayloadExt as _};

/// Public material referred to by a clear PCR control original. A patch may
/// name an avatar only at its registered object path.
pub fn pcr_public_blob_dependencies(event: &Event) -> Result<BTreeSet<BlobRef>> {
    let mut blobs = BTreeSet::new();
    match event.kind {
        EventKind::MlsGenesis => {
            let genesis = event.as_mls_genesis()?;
            blobs.extend([genesis.group_info_ref, genesis.ratchet_tree_ref]);
        }
        EventKind::MlsCommit => {
            let commit = event.as_mls_commit()?;
            blobs.extend([
                commit.group_info_ref().clone(),
                commit.ratchet_tree_ref().clone(),
            ]);
        }
        EventKind::ProfileCreate => {
            if let Some(avatar) = event.as_profile_create()?.object.avatar_blob_ref {
                blobs.insert(BlobRef::new(avatar.to_string())?);
            }
        }
        EventKind::ProfileUpdate => {
            for (path, op) in event.as_profile_update()?.patch.iter() {
                if arkret_wire::patch::parse_object_path(path)?.as_slice() == ["avatar_blob_ref"]
                    && op.op() == arkret_wire::patch::PatchOpKind::Set
                    && let Some(value) = op.value().filter(|value| !value.is_null())
                {
                    blobs.insert(serde_json::from_value(value.clone())?);
                }
            }
        }
        _ => {}
    }
    Ok(blobs)
}

fn invalid(reason: &str) -> WireError {
    WireError::Protocol(format!("PCR coverage: {reason}"))
}

/// Accumulates verified originals without retaining ciphertext or whole scan pages.
/// The caller obtains the cut independently and authenticates original signatures.
pub struct PcrContentCoverage {
    genesis: EventId,
    cut: CommittedEventRef,
    scope: ScopeRef,
    seen: BTreeSet<EventId>,
    previous_commit: Option<arkret_wire::RealmCommitId>,
    entries: Vec<ContentCoverageEntry>,
    backups: BTreeSet<arkret_wire::BackupId>,
    pages: Vec<ContentCoveragePage>,
}

impl PcrContentCoverage {
    pub fn new(genesis: EventId, cut: CommittedEventRef) -> Result<Self> {
        let scope = ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&genesis),
        };
        if cut.stream_ref.scope_ref() != scope {
            return Err(invalid("trusted cut is outside the PCR stream"));
        }
        Ok(Self {
            genesis,
            cut,
            scope,
            seen: BTreeSet::new(),
            previous_commit: None,
            entries: Vec::new(),
            backups: BTreeSet::new(),
            pages: Vec::new(),
        })
    }

    pub fn append(&mut self, original: &CommittedEventFullView) -> Result<()> {
        let event = &original.event;
        let commit = &original.commit;
        original.validate_shape()?;
        commit.validate_content_address()?;
        event.verify_event_id_matches_content_with_digest_suite(
            arkret_canonical::DigestSuite::Sha256,
        )?;
        let scope = if self.seen.is_empty() {
            if event.event_id != self.genesis
                || event.kind != EventKind::RealmCreate
                || !matches!(
                    event.as_realm_create()?.object.purpose,
                    RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
                )
            {
                return Err(invalid("first original is not the registered PCR create"));
            }
            &ScopeRef::RealmGenesis
        } else {
            &self.scope
        };
        if &event.scope_ref != scope
            || commit.stream_ref != self.cut.stream_ref
            || Some(commit.stream_position) != u64::try_from(self.seen.len()).ok()
            || commit.stream_position > self.cut.stream_position
            || commit.previous_commit_ref != self.previous_commit
            || self.seen.contains(&event.event_id)
        {
            return Err(invalid(
                "original has a different scope, position or predecessor",
            ));
        }
        let source = CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        };
        if source.stream_position == self.cut.stream_position && source != self.cut {
            return Err(invalid("last original differs from the trusted cut"));
        }
        let carriers = event.event_content_envelopes()?;
        let mut blobs = if carriers.is_empty() {
            pcr_public_blob_dependencies(event)?
        } else {
            BTreeSet::new()
        };
        let mut roots = BTreeSet::new();
        let mut backups = BTreeSet::new();
        for carrier in carriers {
            carrier.envelope.validate()?;
            let EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
                carrier.envelope.encryption_context;
            roots.extend(protection.root_refs);
            blobs.extend(protection.blob_refs);
            backups.extend(protection.backup_refs);
        }
        self.previous_commit = Some(commit.commit_id.clone());
        self.seen.insert(event.event_id.clone());
        self.backups.extend(backups);
        self.entries.push(ContentCoverageEntry {
            source,
            root_refs: roots.into_iter().collect(),
            blob_refs: blobs.into_iter().collect(),
        });
        if self.entries.len() == 256 || commit.stream_position == self.cut.stream_position {
            let previous_page_digest = self.pages.last().map(|page| page.page_digest.clone());
            let page_digest = Hash::new(arkret_canonical::canonical_sha256(&serde_json::json!({
                "effective_scope": self.scope, "genesis_event_ref": self.genesis, "cut": self.cut,
                "entries": self.entries, "backup_refs": self.backups, "previous_page_digest": previous_page_digest,
            }))?)?;
            self.pages.push(ContentCoveragePage {
                effective_scope: self.scope.clone(),
                genesis_event_ref: self.genesis.clone(),
                cut: self.cut.clone(),
                entries: std::mem::take(&mut self.entries),
                backup_refs: std::mem::take(&mut self.backups).into_iter().collect(),
                previous_page_digest,
                page_digest,
            });
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Vec<ContentCoveragePage>> {
        if self.previous_commit.as_ref() != Some(&self.cut.commit_id) || !self.entries.is_empty() {
            return Err(invalid("missing originals before the trusted cut"));
        }
        Ok(self.pages)
    }
}
