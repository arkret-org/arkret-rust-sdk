//! Reference `RealmStateSnapshot` (manifest + paged assembly) and per-stream tail continuity
//! verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use arkret_canonical::unsigned_value;
use arkret_identifiers::StreamCommitId;
use arkret_identity::RealmAuthorityKeyMap;
use arkret_schema_conformance::{ProtocolSchemaRegistry, schema_registry_from_spec_artifacts};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::verify_detached_object_signature;
use arkret_wire::{
    CommitStreamHead, DetachedSignatureContext, RealmStateSnapshot, SchemaId, SnapshotFirst,
    SnapshotManifest, SnapshotPage, StreamCommit, StreamRef, stored_snapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{
    Result, ValidatorError, ensure_closed_object, parse_public_key_argument,
    parse_strict_json_document,
};
use crate::stream_observer::{parse_key_directory_map, resolve_detached_key};

/// Optional overrides when verifying a snapshot bundle.
#[derive(Clone, Debug, Default)]
pub struct SnapshotVerificationOptions {
    pub public_key: Option<PublicKeyMaterial>,
}

/// Per-stream tail continuity report relative to a verified `RealmStateSnapshot` cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTailStreamReport {
    pub stream_ref: StreamRef,
    pub snapshot_head_position: u64,
    pub snapshot_head_commit_id: StreamCommitId,
    pub final_position: u64,
    pub final_commit_id: StreamCommitId,
    pub applied_tail_commits: usize,
    pub halted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted_at_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Structured JSON verdict emitted by `verify-snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotVerificationVerdict {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_generation: Option<u64>,
    pub entry_count: usize,
    pub manifest_content_address_valid: bool,
    pub signature_valid: bool,
    pub coverage_valid: bool,
    pub visible_streams_valid: bool,
    pub tail_streams: Vec<SnapshotTailStreamReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Deserialize)]
struct StoredSnapshotCarrier {
    #[serde(with = "stored_snapshot")]
    snapshot: RealmStateSnapshot,
}

#[derive(Deserialize)]
struct TailGroupInput {
    stream_ref: StreamRef,
    commits: Vec<StreamCommit>,
}

/// Verify a `RealmStateSnapshot` (manifest, stored `{ manifest, pages }`, or paged
/// `SnapshotFirst` + `SnapshotPage[]`) and optional incremental `StreamCommit` tails.
///
/// Supported JSON bundle shapes:
/// 1. Direct `SnapshotManifest` (0-entry snapshot) or `{ "manifest": ..., "pages": [...] }` stored
///    snapshot shape.
/// 2. Closed bundle object with:
///    - One of:
///      - `snapshot` (`SnapshotManifest` or `{ "manifest": ..., "pages": [...] }`)
///      - `first` (`SnapshotFirst`) + optional `pages` (`SnapshotPage[]`)
///    - Optional `public_keys`: `{ "<did_url>": "<key>" }`
///    - Optional `default_public_key`: `<multibase|hex|base64url>`
///    - Optional `private_realm`: `bool`
///    - Optional `expected_visible_streams`: `StreamRef[]`
///    - Optional `tail_commits`: either flat `StreamCommit[]` or `{ "stream_ref": ..., "commits":
///      [...] }[]`
pub fn verify_snapshot_bundle_json(
    spec_artifacts_dir: &Path,
    raw_bytes: &[u8],
    options: &SnapshotVerificationOptions,
) -> Result<SnapshotVerificationVerdict> {
    let schema_registry = schema_registry_from_spec_artifacts(spec_artifacts_dir)?;
    let document = parse_strict_json_document(raw_bytes)?;
    let object = document.as_object().ok_or_else(|| {
        ValidatorError::Protocol("snapshot bundle must be a JSON object".to_owned())
    })?;

    let is_direct_manifest =
        object.contains_key("snapshot_id") && object.contains_key("page_digests");
    let is_direct_stored = object.contains_key("manifest")
        && object.contains_key("pages")
        && !object.contains_key("first");

    let (
        snapshot_result,
        keys,
        default_key,
        private_realm,
        expected_visible_streams,
        tail_commits_by_stream,
    ) = if is_direct_manifest {
        let snap = assemble_direct_or_stored_snapshot(&schema_registry, &document);
        (
            snap,
            RealmAuthorityKeyMap::new(),
            options.public_key.clone(),
            None,
            None,
            BTreeMap::new(),
        )
    } else if is_direct_stored {
        let snap = assemble_direct_or_stored_snapshot(&schema_registry, &document);
        (
            snap,
            RealmAuthorityKeyMap::new(),
            options.public_key.clone(),
            None,
            None,
            BTreeMap::new(),
        )
    } else {
        let closed = ensure_closed_object(
            &document,
            "snapshot_bundle",
            &[
                "snapshot",
                "first",
                "pages",
                "public_keys",
                "default_public_key",
                "private_realm",
                "expected_visible_streams",
                "tail_commits",
            ],
        )?;
        let keys = parse_key_directory_map(closed.get("public_keys"))?;
        let bundle_default_key = match closed.get("default_public_key") {
            Some(node) => {
                let raw = node.as_str().ok_or_else(|| {
                    ValidatorError::Protocol(
                        "snapshot_bundle.default_public_key must be a string".to_owned(),
                    )
                })?;
                Some(parse_public_key_argument(raw)?)
            }
            None => None,
        };
        let private_realm = match closed.get("private_realm") {
            Some(node) => Some(node.as_bool().ok_or_else(|| {
                ValidatorError::Protocol("snapshot_bundle.private_realm must be a boolean".into())
            })?),
            None => None,
        };
        let expected_visible = match closed.get("expected_visible_streams") {
            Some(node) => {
                let list: Vec<StreamRef> = serde_json::from_value(node.clone())?;
                Some(list.into_iter().collect::<BTreeSet<_>>())
            }
            None => None,
        };
        let tails = parse_tail_commits(&schema_registry, closed.get("tail_commits"))?;

        let snap = if let Some(first_node) = closed.get("first") {
            let pages_node = closed.get("pages");
            assemble_paged_snapshot(&schema_registry, first_node, pages_node)
        } else if let Some(snapshot_node) = closed.get("snapshot") {
            assemble_direct_or_stored_snapshot(&schema_registry, snapshot_node)
        } else {
            return Err(ValidatorError::Protocol(
                "snapshot_bundle requires either 'snapshot' or 'first'".to_owned(),
            ));
        };

        (
            snap,
            keys,
            options.public_key.clone().or(bundle_default_key),
            private_realm,
            expected_visible,
            tails,
        )
    };

    let snapshot = match snapshot_result {
        Ok(snapshot) => snapshot,
        Err((code, message)) => {
            return Ok(SnapshotVerificationVerdict {
                valid: false,
                snapshot_id: None,
                realm_id: None,
                governance_generation: None,
                entry_count: 0,
                manifest_content_address_valid: false,
                signature_valid: false,
                coverage_valid: false,
                visible_streams_valid: false,
                tail_streams: Vec::new(),
                reason_code: Some(code.to_owned()),
                error_message: Some(message),
            });
        }
    };

    let manifest = snapshot
        .manifest()
        .map_err(|err| ValidatorError::Protocol(err.to_string()))?;

    // Verify RealmSnapshot detached authority signature & content address.
    let Some(public_key) = resolve_detached_key(
        &manifest.signature.verification_method,
        manifest.signature.created_at,
        &keys,
        default_key.as_ref(),
    ) else {
        return Ok(SnapshotVerificationVerdict {
            valid: false,
            snapshot_id: Some(snapshot.snapshot_id.to_string()),
            realm_id: Some(snapshot.realm_id.to_string()),
            governance_generation: Some(snapshot.governance_generation),
            entry_count: snapshot.current_state_entries.len(),
            manifest_content_address_valid: true,
            signature_valid: false,
            coverage_valid: false,
            visible_streams_valid: false,
            tail_streams: Vec::new(),
            reason_code: Some("verification_key_unavailable".to_owned()),
            error_message: Some(format!(
                "missing authority public key for snapshot verification_method '{}'",
                manifest.signature.verification_method
            )),
        });
    };

    let unsigned_manifest = unsigned_value(&manifest, &["signature"])?;
    if let Err(error) = verify_detached_object_signature(
        &manifest.signature,
        &unsigned_manifest,
        DetachedSignatureContext::RealmSnapshot,
        &public_key,
    ) {
        return Ok(SnapshotVerificationVerdict {
            valid: false,
            snapshot_id: Some(snapshot.snapshot_id.to_string()),
            realm_id: Some(snapshot.realm_id.to_string()),
            governance_generation: Some(snapshot.governance_generation),
            entry_count: snapshot.current_state_entries.len(),
            manifest_content_address_valid: true,
            signature_valid: false,
            coverage_valid: false,
            visible_streams_valid: false,
            tail_streams: Vec::new(),
            reason_code: Some("signature_invalid".to_owned()),
            error_message: Some(error.to_string()),
        });
    }

    if let Err(error) = snapshot.validate_coverage() {
        return Ok(SnapshotVerificationVerdict {
            valid: false,
            snapshot_id: Some(snapshot.snapshot_id.to_string()),
            realm_id: Some(snapshot.realm_id.to_string()),
            governance_generation: Some(snapshot.governance_generation),
            entry_count: snapshot.current_state_entries.len(),
            manifest_content_address_valid: true,
            signature_valid: true,
            coverage_valid: false,
            visible_streams_valid: false,
            tail_streams: Vec::new(),
            reason_code: Some("snapshot_coverage_invalid".to_owned()),
            error_message: Some(error.to_string()),
        });
    }

    if let Some(expected_streams) = &expected_visible_streams {
        let is_private = private_realm.unwrap_or(false);
        if let Err(error) = snapshot.validate_visible_streams(is_private, expected_streams) {
            return Ok(SnapshotVerificationVerdict {
                valid: false,
                snapshot_id: Some(snapshot.snapshot_id.to_string()),
                realm_id: Some(snapshot.realm_id.to_string()),
                governance_generation: Some(snapshot.governance_generation),
                entry_count: snapshot.current_state_entries.len(),
                manifest_content_address_valid: true,
                signature_valid: true,
                coverage_valid: true,
                visible_streams_valid: false,
                tail_streams: Vec::new(),
                reason_code: Some("visible_streams_mismatch".to_owned()),
                error_message: Some(error.to_string()),
            });
        }
    }

    // Evaluate per-stream incremental tail continuity independently per stream.
    let head_by_stream: BTreeMap<StreamRef, CommitStreamHead> = snapshot
        .visible_stream_heads
        .iter()
        .map(|head| (head.stream_ref.clone(), head.clone()))
        .collect();

    let mut unknown_tail_stream: Option<StreamRef> = None;
    for stream_ref in tail_commits_by_stream.keys() {
        if !head_by_stream.contains_key(stream_ref) {
            unknown_tail_stream = Some(stream_ref.clone());
            break;
        }
    }
    if let Some(unlisted) = unknown_tail_stream {
        return Ok(SnapshotVerificationVerdict {
            valid: false,
            snapshot_id: Some(snapshot.snapshot_id.to_string()),
            realm_id: Some(snapshot.realm_id.to_string()),
            governance_generation: Some(snapshot.governance_generation),
            entry_count: snapshot.current_state_entries.len(),
            manifest_content_address_valid: true,
            signature_valid: true,
            coverage_valid: true,
            visible_streams_valid: true,
            tail_streams: Vec::new(),
            reason_code: Some("tail_stream_not_in_snapshot".to_owned()),
            error_message: Some(format!(
                "tail_commits references stream {unlisted:?} absent from snapshot.visible_stream_heads"
            )),
        });
    }

    let mut tail_reports = Vec::with_capacity(head_by_stream.len());
    let mut any_tail_halted = false;

    for (stream_ref, head) in &head_by_stream {
        let empty = Vec::new();
        let commits = tail_commits_by_stream.get(stream_ref).unwrap_or(&empty);
        let report = evaluate_single_stream_tail(
            stream_ref,
            head,
            snapshot.governance_generation,
            commits,
            &keys,
            default_key.as_ref(),
        );
        if report.halted {
            any_tail_halted = true;
        }
        tail_reports.push(report);
    }

    let reason_code = if any_tail_halted {
        Some("stream_tail_gap_or_invalid".to_owned())
    } else {
        None
    };

    Ok(SnapshotVerificationVerdict {
        valid: !any_tail_halted,
        snapshot_id: Some(snapshot.snapshot_id.to_string()),
        realm_id: Some(snapshot.realm_id.to_string()),
        governance_generation: Some(snapshot.governance_generation),
        entry_count: snapshot.current_state_entries.len(),
        manifest_content_address_valid: true,
        signature_valid: true,
        coverage_valid: true,
        visible_streams_valid: true,
        tail_streams: tail_reports,
        reason_code,
        error_message: None,
    })
}

fn assemble_direct_or_stored_snapshot(
    schema_registry: &ProtocolSchemaRegistry,
    node: &Value,
) -> std::result::Result<RealmStateSnapshot, (&'static str, String)> {
    let Some(obj) = node.as_object() else {
        return Err((
            "schema_violation",
            "snapshot must be a JSON object".to_owned(),
        ));
    };
    if obj.contains_key("manifest") && obj.contains_key("pages") {
        if let Some(manifest_node) = obj.get("manifest")
            && let Err(err) =
                schema_registry.validate_value(SchemaId::REALM_STATE_SNAPSHOT_V1, manifest_node)
        {
            return Err(("schema_violation", err.to_string()));
        }
        let mut wrapper = serde_json::Map::new();
        wrapper.insert("snapshot".to_owned(), node.clone());
        let carrier: StoredSnapshotCarrier = serde_json::from_value(Value::Object(wrapper))
            .map_err(|err| ("snapshot_assembly_failed", err.to_string()))?;
        return Ok(carrier.snapshot);
    }
    if let Err(err) = schema_registry.validate_value(SchemaId::REALM_STATE_SNAPSHOT_V1, node) {
        return Err(("schema_violation", err.to_string()));
    }
    let manifest: SnapshotManifest = serde_json::from_value(node.clone())
        .map_err(|err| ("schema_violation", err.to_string()))?;
    RealmStateSnapshot::try_from(manifest)
        .map_err(|err| ("snapshot_assembly_failed", err.to_string()))
}

fn assemble_paged_snapshot(
    schema_registry: &ProtocolSchemaRegistry,
    first_node: &Value,
    pages_node: Option<&Value>,
) -> std::result::Result<RealmStateSnapshot, (&'static str, String)> {
    if let Some(manifest_node) = first_node.get("manifest")
        && let Err(err) =
            schema_registry.validate_value(SchemaId::REALM_STATE_SNAPSHOT_V1, manifest_node)
    {
        return Err(("schema_violation", err.to_string()));
    }
    let first: SnapshotFirst = serde_json::from_value(first_node.clone())
        .map_err(|err| ("schema_violation", err.to_string()))?;
    let extra_pages: Vec<SnapshotPage> = match pages_node {
        Some(node) => serde_json::from_value(node.clone())
            .map_err(|err| ("schema_violation", err.to_string()))?,
        None => Vec::new(),
    };
    let mut assembly = first
        .start()
        .map_err(|err| ("snapshot_assembly_failed", err.to_string()))?;
    for page in extra_pages {
        assembly
            .push(page)
            .map_err(|err| ("snapshot_assembly_failed", err.to_string()))?;
    }
    assembly
        .finish()
        .map_err(|err| ("snapshot_assembly_failed", err.to_string()))
}

fn parse_tail_commits(
    schema_registry: &ProtocolSchemaRegistry,
    node: Option<&Value>,
) -> Result<BTreeMap<StreamRef, Vec<StreamCommit>>> {
    let mut grouped: BTreeMap<StreamRef, Vec<StreamCommit>> = BTreeMap::new();
    let Some(node) = node else {
        return Ok(grouped);
    };
    let items = node.as_array().ok_or_else(|| {
        ValidatorError::Protocol("snapshot_bundle.tail_commits must be a JSON array".to_owned())
    })?;
    for item in items {
        let obj = item.as_object().ok_or_else(|| {
            ValidatorError::Protocol("tail_commits entry must be a JSON object".to_owned())
        })?;
        if obj.contains_key("commits") && obj.contains_key("stream_ref") {
            ensure_closed_object(item, "tail_commits_group", &["stream_ref", "commits"])?;
            if let Some(commits_arr) = obj.get("commits").and_then(Value::as_array) {
                for c_doc in commits_arr {
                    schema_registry.validate_value(SchemaId::STREAM_COMMIT_V1, c_doc)?;
                }
            }
            let group: TailGroupInput = serde_json::from_value(item.clone())?;
            for commit in group.commits {
                if commit.stream_ref != group.stream_ref {
                    return Err(ValidatorError::Protocol(format!(
                        "tail_commits group for {:?} contains commit for {:?}",
                        group.stream_ref, commit.stream_ref
                    )));
                }
                grouped
                    .entry(group.stream_ref.clone())
                    .or_default()
                    .push(commit);
            }
        } else {
            schema_registry.validate_value(SchemaId::STREAM_COMMIT_V1, item)?;
            let commit: StreamCommit = serde_json::from_value(item.clone())?;
            grouped
                .entry(commit.stream_ref.clone())
                .or_default()
                .push(commit);
        }
    }
    Ok(grouped)
}

fn evaluate_single_stream_tail(
    stream_ref: &StreamRef,
    head: &CommitStreamHead,
    snapshot_generation: u64,
    commits: &[StreamCommit],
    keys: &RealmAuthorityKeyMap,
    default_key: Option<&PublicKeyMaterial>,
) -> SnapshotTailStreamReport {
    let mut current_pos = head.stream_position;
    let mut current_id = head.commit_id.clone();
    let mut current_gen = snapshot_generation;
    let mut prev_commit: Option<StreamCommit> = None;
    let mut applied = 0usize;

    for (idx, commit) in commits.iter().enumerate() {
        if let Err(err) = commit.validate_content_address() {
            return SnapshotTailStreamReport {
                stream_ref: stream_ref.clone(),
                snapshot_head_position: head.stream_position,
                snapshot_head_commit_id: head.commit_id.clone(),
                final_position: current_pos,
                final_commit_id: current_id,
                applied_tail_commits: applied,
                halted: true,
                halted_at_index: Some(idx),
                recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                error_code: Some("commit_content_address_invalid".to_owned()),
                detail: Some(err.to_string()),
            };
        }

        let Some(public_key) = resolve_detached_key(
            &commit.signature.verification_method,
            commit.signature.created_at,
            keys,
            default_key,
        ) else {
            return SnapshotTailStreamReport {
                stream_ref: stream_ref.clone(),
                snapshot_head_position: head.stream_position,
                snapshot_head_commit_id: head.commit_id.clone(),
                final_position: current_pos,
                final_commit_id: current_id,
                applied_tail_commits: applied,
                halted: true,
                halted_at_index: Some(idx),
                recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                error_code: Some("verification_key_unavailable".to_owned()),
                detail: Some(format!(
                    "missing authority public key for '{}'",
                    commit.signature.verification_method
                )),
            };
        };

        let unsigned_commit = match unsigned_value(commit, &["signature"]) {
            Ok(doc) => doc,
            Err(err) => {
                return SnapshotTailStreamReport {
                    stream_ref: stream_ref.clone(),
                    snapshot_head_position: head.stream_position,
                    snapshot_head_commit_id: head.commit_id.clone(),
                    final_position: current_pos,
                    final_commit_id: current_id,
                    applied_tail_commits: applied,
                    halted: true,
                    halted_at_index: Some(idx),
                    recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                    error_code: Some("commit_content_address_invalid".to_owned()),
                    detail: Some(err.to_string()),
                };
            }
        };

        if let Err(err) = verify_detached_object_signature(
            &commit.signature,
            &unsigned_commit,
            DetachedSignatureContext::StreamCommit,
            &public_key,
        ) {
            return SnapshotTailStreamReport {
                stream_ref: stream_ref.clone(),
                snapshot_head_position: head.stream_position,
                snapshot_head_commit_id: head.commit_id.clone(),
                final_position: current_pos,
                final_commit_id: current_id,
                applied_tail_commits: applied,
                halted: true,
                halted_at_index: Some(idx),
                recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                error_code: Some("signature_invalid".to_owned()),
                detail: Some(err.to_string()),
            };
        }

        if commit.governance_generation < current_gen {
            return SnapshotTailStreamReport {
                stream_ref: stream_ref.clone(),
                snapshot_head_position: head.stream_position,
                snapshot_head_commit_id: head.commit_id.clone(),
                final_position: current_pos,
                final_commit_id: current_id,
                applied_tail_commits: applied,
                halted: true,
                halted_at_index: Some(idx),
                recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                error_code: Some("governance_generation_regression".to_owned()),
                detail: Some(format!(
                    "tail commit generation {} regressed below {current_gen}",
                    commit.governance_generation
                )),
            };
        }

        if let Some(prev) = &prev_commit {
            if let Err(err) = commit.validate_successor_of(prev) {
                let code = match err {
                    arkret_wire::WireError::StreamPositionGap { .. } => "stream_position_gap",
                    _ => "stream_tail_chain_mismatch",
                };
                return SnapshotTailStreamReport {
                    stream_ref: stream_ref.clone(),
                    snapshot_head_position: head.stream_position,
                    snapshot_head_commit_id: head.commit_id.clone(),
                    final_position: current_pos,
                    final_commit_id: current_id,
                    applied_tail_commits: applied,
                    halted: true,
                    halted_at_index: Some(idx),
                    recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                    error_code: Some(code.to_owned()),
                    detail: Some(err.to_string()),
                };
            }
        } else {
            let expected_pos = match head.stream_position.checked_add(1) {
                Some(pos) => pos,
                None => {
                    return SnapshotTailStreamReport {
                        stream_ref: stream_ref.clone(),
                        snapshot_head_position: head.stream_position,
                        snapshot_head_commit_id: head.commit_id.clone(),
                        final_position: current_pos,
                        final_commit_id: current_id,
                        applied_tail_commits: applied,
                        halted: true,
                        halted_at_index: Some(idx),
                        recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                        error_code: Some("stream_position_overflow".to_owned()),
                        detail: Some("snapshot head stream_position overflowed".to_owned()),
                    };
                }
            };
            if commit.stream_position != expected_pos
                || commit.previous_commit_ref.as_ref() != Some(&head.commit_id)
            {
                let code = if commit.stream_position > expected_pos {
                    "stream_position_gap"
                } else {
                    "stream_tail_chain_mismatch"
                };
                return SnapshotTailStreamReport {
                    stream_ref: stream_ref.clone(),
                    snapshot_head_position: head.stream_position,
                    snapshot_head_commit_id: head.commit_id.clone(),
                    final_position: current_pos,
                    final_commit_id: current_id,
                    applied_tail_commits: applied,
                    halted: true,
                    halted_at_index: Some(idx),
                    recovery_action: Some("stop_this_stream_and_refetch_snapshot".to_owned()),
                    error_code: Some(code.to_owned()),
                    detail: Some(format!(
                        "first tail commit (pos={}, prev={:?}) does not continue snapshot head (pos={}, commit_id={})",
                        commit.stream_position,
                        commit.previous_commit_ref,
                        head.stream_position,
                        head.commit_id
                    )),
                };
            }
        }

        current_pos = commit.stream_position;
        current_id = commit.commit_id.clone();
        current_gen = commit.governance_generation;
        prev_commit = Some(commit.clone());
        applied += 1;
    }

    SnapshotTailStreamReport {
        stream_ref: stream_ref.clone(),
        snapshot_head_position: head.stream_position,
        snapshot_head_commit_id: head.commit_id.clone(),
        final_position: current_pos,
        final_commit_id: current_id,
        applied_tail_commits: applied,
        halted: false,
        halted_at_index: None,
        recovery_action: None,
        error_code: None,
        detail: None,
    }
}
