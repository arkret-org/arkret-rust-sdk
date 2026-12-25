//! Reference `StreamCommit` observer with per-stream ordering and equivocation freeze.

use std::collections::BTreeMap;
use std::path::Path;

use arkret_canonical::{Timestamp, decode_ed25519_multibase, unsigned_value};
use arkret_identifiers::StreamCommitId;
use arkret_identity::{
    RealmAuthorityFreshness, RealmAuthorityKeyDirectory, RealmAuthorityKeyMap,
    VerifiedRealmAuthority, verify_realm_authority_bundle,
};
use arkret_schema_conformance::{ProtocolSchemaRegistry, schema_registry_from_spec_artifacts};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::verify_detached_object_signature;
use arkret_wire::{
    Base64UrlString, CommitStreamHead, DetachedSignatureContext, DidUrl, RealmAuthorityBundle,
    SchemaId, StreamCommit, StreamRef,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{
    Result, ValidatorError, ensure_closed_object, parse_canonical_timestamp_str,
    parse_public_key_argument, parse_strict_json_document,
};

/// Per-stream terminal or active tracking state maintained by [`ReferenceStreamCommitObserver`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ObservedStreamState {
    Active {
        head: CommitStreamHead,
        governance_generation: u64,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        committed_at: Timestamp,
        accepted_count: u64,
    },
    FrozenEquivocation {
        governance_generation: u64,
        stream_position: u64,
        first_commit_id: StreamCommitId,
        conflicting_commit_id: StreamCommitId,
    },
}

/// Verdict emitted for one observed `StreamCommit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamObservationStatus {
    Accepted,
    IdempotentReplay,
    FrozenEquivocation,
    RejectedFrozenStream,
    RejectedInvalid,
}

/// Structured observation record for a single `StreamCommit` step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCommitObservation {
    pub index: usize,
    pub stream_ref: StreamRef,
    pub governance_generation: u64,
    pub stream_position: u64,
    pub commit_id: StreamCommitId,
    pub status: StreamObservationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Structured JSON verdict returned by `verify-stream`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamBundleVerificationVerdict {
    pub valid: bool,
    pub authority_bundle_verified: bool,
    pub total_commits: usize,
    pub accepted_commits: usize,
    pub idempotent_replays: usize,
    pub frozen_stream_count: usize,
    pub rejected_commits: usize,
    pub observations: Vec<StreamCommitObservation>,
    pub final_streams: Vec<ObservedStreamEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Serializable `(StreamRef, ObservedStreamState)` pair preserving non-string `StreamRef` keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedStreamEntry {
    pub stream_ref: StreamRef,
    pub stream_state: ObservedStreamState,
}

/// Trusted anchor allowing mid-stream tail observation starting after a verified snapshot head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialStreamAnchor {
    pub head: CommitStreamHead,
    #[serde(default)]
    pub governance_generation: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub committed_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
struct ActiveTip {
    last_commit: Option<StreamCommit>,
    head: CommitStreamHead,
    governance_generation: u64,
    committed_at: Timestamp,
    accepted_count: u64,
}

#[derive(Clone, Debug)]
enum InternalStreamTrack {
    Active(ActiveTip),
    Frozen {
        governance_generation: u64,
        stream_position: u64,
        first_commit_id: StreamCommitId,
        conflicting_commit_id: StreamCommitId,
    },
}

/// Stateful reference observer enforcing `StreamCommit` content addressing,
/// authority signature verification, per-stream contiguous chaining, and
/// double-signing equivocation freeze isolated to the affected `StreamRef`.
pub struct ReferenceStreamCommitObserver {
    schema_registry: Option<ProtocolSchemaRegistry>,
    keys: RealmAuthorityKeyMap,
    default_public_key: Option<PublicKeyMaterial>,
    verified_authority: Option<VerifiedRealmAuthority>,
    streams: BTreeMap<StreamRef, InternalStreamTrack>,
    slot_history: BTreeMap<(StreamRef, u64, u64), StreamCommitId>,
}

impl ReferenceStreamCommitObserver {
    pub fn new(keys: RealmAuthorityKeyMap, default_public_key: Option<PublicKeyMaterial>) -> Self {
        Self {
            schema_registry: None,
            keys,
            default_public_key,
            verified_authority: None,
            streams: BTreeMap::new(),
            slot_history: BTreeMap::new(),
        }
    }

    pub fn with_schema_registry(mut self, schema_registry: ProtocolSchemaRegistry) -> Self {
        self.schema_registry = Some(schema_registry);
        self
    }

    pub fn with_verified_authority(mut self, authority: VerifiedRealmAuthority) -> Self {
        self.verified_authority = Some(authority);
        self
    }

    pub fn install_initial_anchor(&mut self, anchor: InitialStreamAnchor) -> Result<()> {
        let stream_ref = anchor.head.stream_ref.clone();
        if self.streams.contains_key(&stream_ref) {
            return Err(ValidatorError::Protocol(format!(
                "duplicate initial stream anchor for {stream_ref:?}"
            )));
        }
        let committed_at = anchor.committed_at.unwrap_or(Timestamp::UNIX_EPOCH);
        self.slot_history.insert(
            (
                stream_ref.clone(),
                anchor.governance_generation,
                anchor.head.stream_position,
            ),
            anchor.head.commit_id.clone(),
        );
        self.streams.insert(
            stream_ref,
            InternalStreamTrack::Active(ActiveTip {
                last_commit: None,
                head: anchor.head,
                governance_generation: anchor.governance_generation,
                committed_at,
                accepted_count: 0,
            }),
        );
        Ok(())
    }

    pub fn stream_state(&self, stream_ref: &StreamRef) -> Option<ObservedStreamState> {
        self.streams.get(stream_ref).map(project_track)
    }

    pub fn final_stream_entries(&self) -> Vec<ObservedStreamEntry> {
        self.streams
            .iter()
            .map(|(stream_ref, track)| ObservedStreamEntry {
                stream_ref: stream_ref.clone(),
                stream_state: project_track(track),
            })
            .collect()
    }

    pub fn frozen_stream_count(&self) -> usize {
        self.streams
            .values()
            .filter(|track| matches!(track, InternalStreamTrack::Frozen { .. }))
            .count()
    }

    /// Observe one wire JSON `StreamCommit` document (performing schema validation first when a
    /// `ProtocolSchemaRegistry` is configured) and update only its `StreamRef` state.
    pub fn observe_commit_document(
        &mut self,
        index: usize,
        commit_doc: &Value,
    ) -> Result<StreamCommitObservation> {
        if let Some(registry) = &self.schema_registry
            && let Err(error) = registry.validate_value(SchemaId::STREAM_COMMIT_V1, commit_doc)
        {
            let commit: StreamCommit = serde_json::from_value(commit_doc.clone())?;
            return Ok(StreamCommitObservation {
                index,
                stream_ref: commit.stream_ref,
                governance_generation: commit.governance_generation,
                stream_position: commit.stream_position,
                commit_id: commit.commit_id,
                status: StreamObservationStatus::RejectedInvalid,
                reason_code: Some("schema_violation".to_owned()),
                detail: Some(error.to_string()),
            });
        }
        let commit: StreamCommit = serde_json::from_value(commit_doc.clone())?;
        Ok(self.observe_commit(index, &commit))
    }

    /// Observe one typed `StreamCommit`.
    ///
    /// Verification order:
    /// 1. If the target `StreamRef` is already frozen due to prior equivocation, reject
    ///    fail-closed.
    /// 2. Validate structural shape, `commit_id` canonical content address, and authority signature
    ///    (against `VerifiedRealmAuthority` when present, or resolved authority key material). An
    ///    invalid/forged conflicting commit NEVER freezes an honest stream.
    /// 3. Check `(StreamRef, governance_generation, stream_position)` in `slot_history`:
    ///    - Same `commit_id` -> `IdempotentReplay` (no state mutation).
    ///    - Distinct `commit_id` with valid authority signature -> transition ONLY this `StreamRef`
    ///      to `FrozenEquivocation { first_commit_id, conflicting_commit_id }` without picking a
    ///      winner.
    /// 4. Enforce contiguous `stream_position` (`0` at genesis, `head.stream_position + 1`
    ///    thereafter), exact `previous_commit_ref == Some(head.commit_id)`, monotonic
    ///    `governance_generation`, and monotonic `committed_at`.
    pub fn observe_commit(
        &mut self,
        index: usize,
        commit: &StreamCommit,
    ) -> StreamCommitObservation {
        if let Some(InternalStreamTrack::Frozen {
            first_commit_id,
            conflicting_commit_id,
            ..
        }) = self.streams.get(&commit.stream_ref)
        {
            return StreamCommitObservation {
                index,
                stream_ref: commit.stream_ref.clone(),
                governance_generation: commit.governance_generation,
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
                status: StreamObservationStatus::RejectedFrozenStream,
                reason_code: Some("authority_equivocation_frozen".to_owned()),
                detail: Some(format!(
                    "stream is permanently frozen after double-signing between {first_commit_id} and {conflicting_commit_id}"
                )),
            };
        }

        if let Err(error) = commit.validate_content_address() {
            return StreamCommitObservation {
                index,
                stream_ref: commit.stream_ref.clone(),
                governance_generation: commit.governance_generation,
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
                status: StreamObservationStatus::RejectedInvalid,
                reason_code: Some("commit_content_address_invalid".to_owned()),
                detail: Some(error.to_string()),
            };
        }

        if let Err((code, message)) = self.verify_commit_authority_signature(commit) {
            return StreamCommitObservation {
                index,
                stream_ref: commit.stream_ref.clone(),
                governance_generation: commit.governance_generation,
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
                status: StreamObservationStatus::RejectedInvalid,
                reason_code: Some(code.to_owned()),
                detail: Some(message),
            };
        }

        let slot = (
            commit.stream_ref.clone(),
            commit.governance_generation,
            commit.stream_position,
        );
        if let Some(existing_id) = self.slot_history.get(&slot).cloned() {
            if existing_id == commit.commit_id {
                return StreamCommitObservation {
                    index,
                    stream_ref: commit.stream_ref.clone(),
                    governance_generation: commit.governance_generation,
                    stream_position: commit.stream_position,
                    commit_id: commit.commit_id.clone(),
                    status: StreamObservationStatus::IdempotentReplay,
                    reason_code: None,
                    detail: Some("idempotent replay of already accepted StreamCommit".to_owned()),
                };
            }
            self.streams.insert(
                commit.stream_ref.clone(),
                InternalStreamTrack::Frozen {
                    governance_generation: commit.governance_generation,
                    stream_position: commit.stream_position,
                    first_commit_id: existing_id.clone(),
                    conflicting_commit_id: commit.commit_id.clone(),
                },
            );
            return StreamCommitObservation {
                index,
                stream_ref: commit.stream_ref.clone(),
                governance_generation: commit.governance_generation,
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
                status: StreamObservationStatus::FrozenEquivocation,
                reason_code: Some("authority_double_signing_equivocation".to_owned()),
                detail: Some(format!(
                    "conflicting valid signatures at generation {} position {}: first={}, conflicting={}",
                    commit.governance_generation,
                    commit.stream_position,
                    existing_id,
                    commit.commit_id
                )),
            };
        }

        match self.streams.get(&commit.stream_ref) {
            None => {
                if commit.stream_position != 0 || commit.previous_commit_ref.is_some() {
                    return StreamCommitObservation {
                        index,
                        stream_ref: commit.stream_ref.clone(),
                        governance_generation: commit.governance_generation,
                        stream_position: commit.stream_position,
                        commit_id: commit.commit_id.clone(),
                        status: StreamObservationStatus::RejectedInvalid,
                        reason_code: Some("stream_position_gap".to_owned()),
                        detail: Some(format!(
                            "unanchored stream must begin at stream_position 0, got {}",
                            commit.stream_position
                        )),
                    };
                }
            }
            Some(InternalStreamTrack::Active(tip)) => {
                if commit.governance_generation < tip.governance_generation {
                    return StreamCommitObservation {
                        index,
                        stream_ref: commit.stream_ref.clone(),
                        governance_generation: commit.governance_generation,
                        stream_position: commit.stream_position,
                        commit_id: commit.commit_id.clone(),
                        status: StreamObservationStatus::RejectedInvalid,
                        reason_code: Some("governance_generation_regression".to_owned()),
                        detail: Some(format!(
                            "commit governance_generation {} regressed below active generation {}",
                            commit.governance_generation, tip.governance_generation
                        )),
                    };
                }
                if let Some(previous_commit) = &tip.last_commit {
                    if let Err(error) = commit.validate_successor_of(previous_commit) {
                        let code = match error {
                            arkret_wire::WireError::StreamPositionGap { .. } => {
                                "stream_position_gap"
                            }
                            _ => "stream_chain_mismatch",
                        };
                        return StreamCommitObservation {
                            index,
                            stream_ref: commit.stream_ref.clone(),
                            governance_generation: commit.governance_generation,
                            stream_position: commit.stream_position,
                            commit_id: commit.commit_id.clone(),
                            status: StreamObservationStatus::RejectedInvalid,
                            reason_code: Some(code.to_owned()),
                            detail: Some(error.to_string()),
                        };
                    }
                } else {
                    let expected_pos = match tip.head.stream_position.checked_add(1) {
                        Some(pos) => pos,
                        None => {
                            return StreamCommitObservation {
                                index,
                                stream_ref: commit.stream_ref.clone(),
                                governance_generation: commit.governance_generation,
                                stream_position: commit.stream_position,
                                commit_id: commit.commit_id.clone(),
                                status: StreamObservationStatus::RejectedInvalid,
                                reason_code: Some("stream_position_overflow".to_owned()),
                                detail: Some("anchor stream_position overflowed".to_owned()),
                            };
                        }
                    };
                    if commit.stream_position != expected_pos {
                        let code = if commit.stream_position > expected_pos {
                            "stream_position_gap"
                        } else {
                            "stream_chain_mismatch"
                        };
                        return StreamCommitObservation {
                            index,
                            stream_ref: commit.stream_ref.clone(),
                            governance_generation: commit.governance_generation,
                            stream_position: commit.stream_position,
                            commit_id: commit.commit_id.clone(),
                            status: StreamObservationStatus::RejectedInvalid,
                            reason_code: Some(code.to_owned()),
                            detail: Some(format!(
                                "expected stream_position {expected_pos} after anchor, got {}",
                                commit.stream_position
                            )),
                        };
                    }
                    if commit.previous_commit_ref.as_ref() != Some(&tip.head.commit_id) {
                        return StreamCommitObservation {
                            index,
                            stream_ref: commit.stream_ref.clone(),
                            governance_generation: commit.governance_generation,
                            stream_position: commit.stream_position,
                            commit_id: commit.commit_id.clone(),
                            status: StreamObservationStatus::RejectedInvalid,
                            reason_code: Some("stream_chain_mismatch".to_owned()),
                            detail: Some(
                                "previous_commit_id does not match initial stream anchor commit_id"
                                    .to_owned(),
                            ),
                        };
                    }
                    if commit.committed_at < tip.committed_at {
                        return StreamCommitObservation {
                            index,
                            stream_ref: commit.stream_ref.clone(),
                            governance_generation: commit.governance_generation,
                            stream_position: commit.stream_position,
                            commit_id: commit.commit_id.clone(),
                            status: StreamObservationStatus::RejectedInvalid,
                            reason_code: Some("committed_at_regression".to_owned()),
                            detail: Some(
                                "StreamCommit committed_at regressed below anchor timestamp"
                                    .to_owned(),
                            ),
                        };
                    }
                }
            }
            Some(InternalStreamTrack::Frozen { .. }) => unreachable!("handled at entry"),
        }

        let next_count = match self.streams.get(&commit.stream_ref) {
            Some(InternalStreamTrack::Active(tip)) => tip.accepted_count.saturating_add(1),
            _ => 1,
        };
        self.slot_history.insert(slot, commit.commit_id.clone());
        self.streams.insert(
            commit.stream_ref.clone(),
            InternalStreamTrack::Active(ActiveTip {
                last_commit: Some(commit.clone()),
                head: CommitStreamHead {
                    stream_ref: commit.stream_ref.clone(),
                    stream_position: commit.stream_position,
                    commit_id: commit.commit_id.clone(),
                },
                governance_generation: commit.governance_generation,
                committed_at: commit.committed_at,
                accepted_count: next_count,
            }),
        );

        StreamCommitObservation {
            index,
            stream_ref: commit.stream_ref.clone(),
            governance_generation: commit.governance_generation,
            stream_position: commit.stream_position,
            commit_id: commit.commit_id.clone(),
            status: StreamObservationStatus::Accepted,
            reason_code: None,
            detail: None,
        }
    }

    fn verify_commit_authority_signature(
        &self,
        commit: &StreamCommit,
    ) -> std::result::Result<(), (&'static str, String)> {
        if let Some(authority) = &self.verified_authority {
            let directory = CombinedKeyDirectory {
                keys: &self.keys,
                default_public_key: self.default_public_key.as_ref(),
            };
            authority
                .verify_commit(commit, &directory)
                .map_err(|err| ("signature_invalid", err.to_string()))?;
            return Ok(());
        }

        let public_key = resolve_detached_key(
            &commit.signature.verification_method,
            commit.signature.created_at,
            &self.keys,
            self.default_public_key.as_ref(),
        )
        .ok_or_else(|| {
            (
                "verification_key_unavailable",
                format!(
                    "missing authority public key for verification_method '{}'",
                    commit.signature.verification_method
                ),
            )
        })?;

        let unsigned_commit = unsigned_value(commit, &["signature"])
            .map_err(|err| ("commit_content_address_invalid", err.to_string()))?;
        verify_detached_object_signature(
            &commit.signature,
            &unsigned_commit,
            DetachedSignatureContext::StreamCommit,
            &public_key,
        )
        .map_err(|err| ("signature_invalid", err.to_string()))
    }
}

struct CombinedKeyDirectory<'a> {
    keys: &'a RealmAuthorityKeyMap,
    default_public_key: Option<&'a PublicKeyMaterial>,
}

impl RealmAuthorityKeyDirectory for CombinedKeyDirectory<'_> {
    fn public_key(&self, verification_method: &DidUrl) -> Option<PublicKeyMaterial> {
        resolve_detached_key(
            verification_method,
            Timestamp::UNIX_EPOCH,
            self.keys,
            self.default_public_key,
        )
    }

    fn public_key_at(
        &self,
        verification_method: &DidUrl,
        signed_at: Timestamp,
    ) -> Option<PublicKeyMaterial> {
        resolve_detached_key(
            verification_method,
            signed_at,
            self.keys,
            self.default_public_key,
        )
    }
}

pub(crate) fn resolve_detached_key(
    verification_method: &DidUrl,
    signed_at: Timestamp,
    keys: &RealmAuthorityKeyMap,
    default_public_key: Option<&PublicKeyMaterial>,
) -> Option<PublicKeyMaterial> {
    if let Some(key) = keys.public_key_at(verification_method, signed_at) {
        return Some(key);
    }
    if let Some(rest) = verification_method.as_str().strip_prefix("did:key:") {
        let multibase = rest.split('#').next().unwrap_or(rest);
        if decode_ed25519_multibase(multibase).is_ok() {
            return Some(PublicKeyMaterial::Ed25519Multibase {
                value: multibase.to_owned(),
            });
        }
    }
    default_public_key.cloned()
}

pub(crate) fn parse_key_directory_map(node: Option<&Value>) -> Result<RealmAuthorityKeyMap> {
    let mut map = RealmAuthorityKeyMap::new();
    let Some(node) = node else {
        return Ok(map);
    };
    let object = node.as_object().ok_or_else(|| {
        ValidatorError::Protocol("public_keys must be a JSON object mapping DidUrl to key".into())
    })?;
    for (did_url_raw, key_node) in object {
        let did_url = DidUrl::new(did_url_raw.clone()).map_err(|err| {
            ValidatorError::Protocol(format!("invalid DidUrl key '{did_url_raw}': {err}"))
        })?;
        let material = if let Some(key_str) = key_node.as_str() {
            parse_public_key_argument(key_str)?
        } else if key_node.is_object() {
            let material = PublicKeyMaterial::Jwk {
                value: key_node.clone(),
            };
            material.ed25519_bytes()?;
            material
        } else {
            return Err(ValidatorError::Protocol(format!(
                "public_keys entry for '{did_url_raw}' must be a key string or JWK object"
            )));
        };
        map.insert(&did_url, material);
    }
    Ok(map)
}

fn project_track(track: &InternalStreamTrack) -> ObservedStreamState {
    match track {
        InternalStreamTrack::Active(tip) => ObservedStreamState::Active {
            head: tip.head.clone(),
            governance_generation: tip.governance_generation,
            committed_at: tip.committed_at,
            accepted_count: tip.accepted_count,
        },
        InternalStreamTrack::Frozen {
            governance_generation,
            stream_position,
            first_commit_id,
            conflicting_commit_id,
        } => ObservedStreamState::FrozenEquivocation {
            governance_generation: *governance_generation,
            stream_position: *stream_position,
            first_commit_id: first_commit_id.clone(),
            conflicting_commit_id: conflicting_commit_id.clone(),
        },
    }
}

/// Verify a JSON stream bundle from disk or memory (`verify-stream` subcommand).
///
/// Supported bundle shapes:
/// - A JSON array of `StreamCommit` objects (when `--public-key` or `did:key` methods are used), or
/// - A closed JSON object containing:
///   - `commits`: array of `StreamCommit` objects (required)
///   - `public_keys`: optional `{ "<did_url>": "<multibase|hex|base64url|jwk>" }`
///   - `default_public_key`: optional `<multibase|hex|base64url>`
///   - `initial_anchors`: optional array of `InitialStreamAnchor`
///   - `authority_bundle`: optional `RealmAuthorityBundle`
///   - `authority_freshness`: optional `{ "now": "<timestamp>", "expected_nonce": "<base64url>" }`
pub fn verify_stream_bundle_json(
    spec_artifacts_dir: &Path,
    raw_bytes: &[u8],
    cli_public_key: Option<&PublicKeyMaterial>,
) -> Result<StreamBundleVerificationVerdict> {
    let schema_registry = schema_registry_from_spec_artifacts(spec_artifacts_dir)?;
    let document = parse_strict_json_document(raw_bytes)?;

    let (commits_array, keys, default_key, anchors, authority_bundle_opt, authority_freshness_opt) =
        if let Some(arr) = document.as_array() {
            (
                arr.clone(),
                RealmAuthorityKeyMap::new(),
                cli_public_key.cloned(),
                Vec::new(),
                None,
                None,
            )
        } else {
            let obj = ensure_closed_object(
                &document,
                "stream_bundle",
                &[
                    "commits",
                    "public_keys",
                    "default_public_key",
                    "initial_anchors",
                    "authority_bundle",
                    "authority_freshness",
                ],
            )?;
            let commits_val = obj
                .get("commits")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ValidatorError::Protocol(
                        "stream_bundle.commits must be a JSON array".to_owned(),
                    )
                })?
                .clone();
            let keys = parse_key_directory_map(obj.get("public_keys"))?;
            let bundle_default_key = match obj.get("default_public_key") {
                Some(node) => {
                    let raw = node.as_str().ok_or_else(|| {
                        ValidatorError::Protocol(
                            "stream_bundle.default_public_key must be a string".to_owned(),
                        )
                    })?;
                    Some(parse_public_key_argument(raw)?)
                }
                None => None,
            };
            let anchors = match obj.get("initial_anchors") {
                Some(node) => serde_json::from_value::<Vec<InitialStreamAnchor>>(node.clone())?,
                None => Vec::new(),
            };
            let bundle = match obj.get("authority_bundle") {
                Some(node) => {
                    schema_registry.validate_value(SchemaId::REALM_AUTHORITY_BUNDLE_V1, node)?;
                    Some(serde_json::from_value::<RealmAuthorityBundle>(
                        node.clone(),
                    )?)
                }
                None => None,
            };
            let freshness = match obj.get("authority_freshness") {
                Some(node) => {
                    let f_obj = ensure_closed_object(
                        node,
                        "authority_freshness",
                        &["now", "expected_nonce"],
                    )?;
                    let now_str = f_obj.get("now").and_then(Value::as_str).ok_or_else(|| {
                        ValidatorError::Protocol("authority_freshness.now is required".to_owned())
                    })?;
                    let now = parse_canonical_timestamp_str(now_str)?;
                    let nonce_str = f_obj
                        .get("expected_nonce")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            ValidatorError::Protocol(
                                "authority_freshness.expected_nonce is required".to_owned(),
                            )
                        })?;
                    let nonce = Base64UrlString::new(nonce_str.to_owned())
                        .map_err(|err| ValidatorError::Protocol(err.to_owned()))?;
                    Some(RealmAuthorityFreshness::new(now, nonce))
                }
                None => None,
            };
            (
                commits_val,
                keys,
                cli_public_key.cloned().or(bundle_default_key),
                anchors,
                bundle,
                freshness,
            )
        };

    let mut authority_bundle_verified = false;
    let mut observer = ReferenceStreamCommitObserver::new(keys.clone(), default_key.clone())
        .with_schema_registry(schema_registry);

    if let Some(bundle) = authority_bundle_opt {
        let freshness = authority_freshness_opt.unwrap_or_else(|| {
            RealmAuthorityFreshness::new(
                bundle.current_assertion.signature.created_at,
                bundle.current_assertion.nonce.clone(),
            )
        });
        let directory = CombinedKeyDirectory {
            keys: &keys,
            default_public_key: default_key.as_ref(),
        };
        match verify_realm_authority_bundle(&bundle, &freshness, &directory) {
            Ok(verified) => {
                authority_bundle_verified = true;
                observer = observer.with_verified_authority(verified);
            }
            Err(error) => {
                return Ok(StreamBundleVerificationVerdict {
                    valid: false,
                    authority_bundle_verified: false,
                    total_commits: commits_array.len(),
                    accepted_commits: 0,
                    idempotent_replays: 0,
                    frozen_stream_count: 0,
                    rejected_commits: commits_array.len(),
                    observations: Vec::new(),
                    final_streams: Vec::new(),
                    error_message: Some(format!(
                        "RealmAuthorityBundle verification failed: {error}"
                    )),
                });
            }
        }
    }

    for anchor in anchors {
        observer.install_initial_anchor(anchor)?;
    }

    let mut observations = Vec::with_capacity(commits_array.len());
    let mut accepted_commits = 0usize;
    let mut idempotent_replays = 0usize;
    let mut rejected_commits = 0usize;

    for (idx, commit_doc) in commits_array.iter().enumerate() {
        let obs = observer.observe_commit_document(idx, commit_doc)?;
        match obs.status {
            StreamObservationStatus::Accepted => accepted_commits += 1,
            StreamObservationStatus::IdempotentReplay => idempotent_replays += 1,
            StreamObservationStatus::FrozenEquivocation
            | StreamObservationStatus::RejectedFrozenStream
            | StreamObservationStatus::RejectedInvalid => rejected_commits += 1,
        }
        observations.push(obs);
    }

    let frozen_stream_count = observer.frozen_stream_count();
    let valid = rejected_commits == 0 && frozen_stream_count == 0;

    Ok(StreamBundleVerificationVerdict {
        valid,
        authority_bundle_verified,
        total_commits: commits_array.len(),
        accepted_commits,
        idempotent_replays,
        frozen_stream_count,
        rejected_commits,
        observations,
        final_streams: observer.final_stream_entries(),
        error_message: None,
    })
}
