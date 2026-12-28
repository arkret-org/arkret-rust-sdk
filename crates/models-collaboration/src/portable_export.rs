//! Offline portable export archive DTOs and structural integrity verifier
//! (`portable-export-archive.schema.json`, `ak.schema.portable_export_archive.v1`).

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_identifiers::{BlobRef, EventId, StreamCommitId};
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
use arkret_wire::authority_commit::{
    CommittedEventView, RealmAuthorityBundle, RealmStateSnapshot, StreamRef,
};
use arkret_wire::{AccountId, Result, WireError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_ARCHIVE_PATH_LEN: usize = 512;

/// Fixed schema identifier for `ak.schema.portable_export_archive.v1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PortableExportArchiveSchema;

impl PortableExportArchiveSchema {
    pub const WIRE_ID: &'static str = arkret_wire::SchemaId::PORTABLE_EXPORT_ARCHIVE_V1;
}

impl Serialize for PortableExportArchiveSchema {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(Self::WIRE_ID)
    }
}

impl<'de> Deserialize<'de> for PortableExportArchiveSchema {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if value != Self::WIRE_ID {
            return Err(serde::de::Error::custom(format!(
                "expected schema {}, got {value}",
                Self::WIRE_ID
            )));
        }
        Ok(Self)
    }
}

/// Self-contained offline portable export archive manifest
/// (`portable-export-archive.schema.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableExportArchive {
    pub schema: PortableExportArchiveSchema,
    pub exported_by_account_id: AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub exported_at: Timestamp,
    pub scopes: Vec<ExportedScope>,
    pub blobs: Vec<ExportedBlob>,
}

/// Exported Realm scope containing authority proofs, committed events, signer facts,
/// and optional isolated non-authoritative local decrypted views
/// (`portable-export-archive.schema.json#/$defs/exported_scope`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedScope {
    pub authority_bundle: RealmAuthorityBundle,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub latest_snapshot: Option<RealmStateSnapshot>,
    pub committed_events: Vec<CommittedEventView>,
    pub historical_signer_facts: Vec<HistoricalProducerSignerFact>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub local_decrypted_views: Option<Vec<LocalDecryptedView>>,
}

/// Isolated client-decrypted convenience copy strictly marked non-authoritative
/// (`portable-export-archive.schema.json#/$defs/local_decrypted_view`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDecryptedView {
    pub authoritative: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub object_ref: Option<String>,
    pub event_id: EventId,
    pub commit_id: StreamCommitId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub decrypted_content: Option<Map<String, Value>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub decrypted_metadata: Option<Map<String, Value>>,
}

/// Content-addressed Blob manifest entry in a portable export archive
/// (`portable-export-archive.schema.json#/$defs/exported_blob`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedBlob {
    pub blob_ref: BlobRef,
    pub size_bytes: u64,
    pub archive_path: String,
}

fn is_valid_archive_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_ARCHIVE_PATH_LEN || path.starts_with('/') {
        return false;
    }
    path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != ".."
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

impl ExportedBlob {
    pub fn validate(&self) -> Result<()> {
        if self.size_bytes > MAX_SAFE_INTEGER {
            return Err(WireError::Protocol(
                "exported blob size_bytes exceeds safe integer range".into(),
            ));
        }
        if !is_valid_archive_path(&self.archive_path) {
            return Err(WireError::Protocol(format!(
                "invalid portable export archive_path: {}",
                self.archive_path
            )));
        }
        Ok(())
    }
}

impl LocalDecryptedView {
    pub fn validate(&self) -> Result<()> {
        if self.authoritative {
            return Err(WireError::Protocol(
                "local_decrypted_view.authoritative must be false".into(),
            ));
        }
        if self.decrypted_content.is_none() && self.decrypted_metadata.is_none() {
            return Err(WireError::Protocol(
                "local_decrypted_view requires decrypted_content or decrypted_metadata".into(),
            ));
        }
        if let Some(object_ref) = &self.object_ref
            && (object_ref.is_empty() || object_ref.len() > 512)
        {
            return Err(WireError::Protocol(
                "local_decrypted_view.object_ref length out of range".into(),
            ));
        }
        Ok(())
    }
}

impl PortableExportArchive {
    /// Pure offline structural integrity check.
    ///
    /// Verifies:
    /// - unique blob entries with valid archive-relative POSIX paths and safe sizes;
    /// - per-stream contiguous and ordered `stream_position` values with monotonic `committed_at`;
    /// - every `local_decrypted_view` is non-authoritative, carries content or metadata, and
    ///   references an `(event_id, commit_id)` present in the same scope's `committed_events`.
    ///
    /// Cryptographic signature checks and recomputing blob content digests are performed by
    /// the caller with access to the archive file bytes and trust roots.
    pub fn verify_offline_integrity(&self) -> Result<()> {
        let mut seen_blob_entries = BTreeSet::new();
        let mut seen_paths = BTreeSet::new();
        for blob in &self.blobs {
            blob.validate()?;
            if !seen_blob_entries.insert((blob.blob_ref.as_str(), blob.archive_path.as_str())) {
                return Err(WireError::Protocol(format!(
                    "duplicate exported blob entry: {}",
                    blob.blob_ref
                )));
            }
            if !seen_paths.insert(blob.archive_path.as_str()) {
                return Err(WireError::Protocol(format!(
                    "duplicate exported blob archive_path: {}",
                    blob.archive_path
                )));
            }
        }

        for scope in &self.scopes {
            let mut per_stream_state: BTreeMap<&StreamRef, (u64, Timestamp)> = BTreeMap::new();
            let mut known_commits: BTreeSet<(String, String)> = BTreeSet::new();

            for entry in &scope.committed_events {
                entry.validate_shape()?;
                let commit = entry.commit();
                if let Some((prev_pos, prev_ts)) = per_stream_state.get(&commit.stream_ref) {
                    if commit.stream_position != prev_pos.saturating_add(1) {
                        return Err(WireError::Protocol(format!(
                            "exported stream {:?} is not contiguous at position {}",
                            commit.stream_ref, commit.stream_position
                        )));
                    }
                    if commit.committed_at < *prev_ts {
                        return Err(WireError::Protocol(format!(
                            "exported stream {:?} has non-monotonic committed_at at position {}",
                            commit.stream_ref, commit.stream_position
                        )));
                    }
                }
                if commit.committed_at > self.exported_at {
                    return Err(WireError::Protocol(format!(
                        "exported commit {} committed_at exceeds archive exported_at",
                        commit.commit_id
                    )));
                }
                per_stream_state.insert(
                    &commit.stream_ref,
                    (commit.stream_position, commit.committed_at),
                );
                known_commits.insert((commit.event_ref.to_string(), commit.commit_id.to_string()));
            }

            if let Some(views) = &scope.local_decrypted_views {
                for view in views {
                    view.validate()?;
                    if !known_commits
                        .contains(&(view.event_id.to_string(), view.commit_id.to_string()))
                    {
                        return Err(WireError::Protocol(format!(
                            "local_decrypted_view references unknown committed event ({}, {})",
                            view.event_id, view.commit_id
                        )));
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn archive_path_rejects_traversal_and_absolute_paths() {
        for valid in ["blobs/abc123.bin", "media/2026/item_1-v1.dat", "root.bin"] {
            assert!(is_valid_archive_path(valid), "expected valid: {valid}");
        }
        for invalid in ["", "/abs/path", "../escape", "a/../b", "a//b", "a/b c"] {
            assert!(
                !is_valid_archive_path(invalid),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn local_decrypted_view_rejects_authoritative_true_and_empty_payload() {
        let mut ev = [0u8; 33];
        ev[0] = 0x01;
        let event_id =
            EventId::new(arkret_identifiers::encode_event_token("ak:event:", ev)).unwrap();
        let commit_id = StreamCommitId::from_digest([0x02; 32]);

        let authoritative_true = json!({
            "authoritative": true,
            "event_id": event_id.as_str(),
            "commit_id": commit_id.as_str(),
            "decrypted_content": {"text": "hi"}
        });
        let parsed: LocalDecryptedView = serde_json::from_value(authoritative_true).unwrap();
        assert!(parsed.validate().is_err());

        let empty_payload = json!({
            "authoritative": false,
            "event_id": event_id.as_str(),
            "commit_id": commit_id.as_str()
        });
        let parsed: LocalDecryptedView = serde_json::from_value(empty_payload).unwrap();
        assert!(parsed.validate().is_err());

        let valid = json!({
            "authoritative": false,
            "event_id": event_id.as_str(),
            "commit_id": commit_id.as_str(),
            "decrypted_content": {"text": "hi"}
        });
        let parsed: LocalDecryptedView = serde_json::from_value(valid).unwrap();
        assert!(parsed.validate().is_ok());
    }
}
