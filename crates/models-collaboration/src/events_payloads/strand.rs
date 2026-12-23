//! Strand lifecycle and ordering event payloads.

use crate::internal_prelude::*;
use crate::strand_watch_operations::StrandWatchValue;

// `strand_move_payload` uses `models::operation_payloads::StrandMovePayload`.

// `strand_reorder_payload` now has a strong type:
// `models::operation_payloads::StrandReorderPayload` (single List-Space
// re-rank; `additionalProperties:false`).

/// Strong payload for `ak.realm.default_strand.set`.
///
/// `strand_id` is required on the wire and allows an explicit `null` (`None`)
/// to actively clear the Realm default Strand pointer while rejecting omission.
/// `expected_default_strand_id` is absent only for a confirmed never-written
/// pointer; an explicit `null` matches either never-written or cleared, and a
/// concrete Strand ID matches that exact current pointer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSetDefaultStrandPayload {
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub strand_id: Option<StrandId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null"
    )]
    pub expected_default_strand_id: Option<Option<StrandId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
}

impl RealmSetDefaultStrandPayload {
    pub fn new(strand_id: StrandId) -> Self {
        Self {
            strand_id: Some(strand_id),
            expected_default_strand_id: None,
            reason: None,
        }
    }

    pub fn clear() -> Self {
        Self {
            strand_id: None,
            expected_default_strand_id: None,
            reason: None,
        }
    }

    pub fn expecting(mut self, strand_id: StrandId) -> Self {
        self.expected_default_strand_id = Some(Some(strand_id));
        self
    }

    /// Match a never-written or cleared pointer using an explicit JSON null.
    pub fn expecting_no_default(mut self) -> Self {
        self.expected_default_strand_id = Some(None);
        self
    }
}

// `strand_watch_set_payload` now has a strong type:
// `models::operation_payloads::StrandWatchSetPayload` (carries the
// `StrandWatchLevel` enum / nullable `level` clear path and the
// `level_public`/`expected_value` CAS fields; `additionalProperties:false`).

/// Shared payload for `ak.strand.update` and `ak.strand.tracks.update`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandPatchPayload {
    pub strand_id: StrandId,
    pub patch: Patch,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub expected_state_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null"
    )]
    pub expected_synthesis_commit_id: Option<Option<StreamCommitId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub participant_authority_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_uint64_decimal"
    )]
    pub audience_revision: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialPlacement {
    pub board_space_id: SpaceId,
    pub target_space_id: SpaceId,
    pub rank: String,
}

impl StrandCreatePayload {
    pub fn validate(&self) -> Result<()> {
        if let Some(placement) = &self.initial_placement {
            validate_chat_rank(&placement.rank)?;
        }
        if self.object.stage.is_some() || self.object.stage_changed_at.is_some() {
            return Err(WireError::Protocol(
                "Strand stage must be initialized by a stage transition".into(),
            ));
        }
        for block in self.object.content.iter().chain(
            self.object
                .tracks
                .values()
                .filter_map(|track| track.content.as_ref()),
        ) {
            block.validate_media_carrier(false)?;
        }
        Ok(())
    }
}

impl StrandPatchPayload {
    /// Set or clear only the flat Chat default rank using a complete current CAS.
    pub fn for_chat_rank(
        strand_id: StrandId,
        rank: Option<String>,
        expected_state_digest: Hash,
    ) -> Result<Self> {
        let mut patch = Patch::new();
        let op = match rank {
            Some(rank) => {
                validate_chat_rank(&rank)?;
                PatchOp::set(Value::String(rank))
            }
            None => PatchOp::unset(),
        };
        patch.insert_op("chat_rank", op)?;
        let payload = Self {
            participant_authority_digest: None,
            audience_revision: None,
            strand_id,
            patch,
            expected_state_digest: Some(expected_state_digest),
            expected_synthesis_commit_id: None,
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Pure target/CAS check for the Realm authority cut and verified replicas.
    /// Authorization is independently evaluated by the accepting Station.
    pub fn validate_chat_rank_update(&self, current_value: &Value) -> Result<()> {
        self.validate()?;
        let Some((_, op)) = self
            .patch
            .iter()
            .find(|(path, _)| path.as_str() == "chat_rank")
        else {
            return Ok(());
        };
        let current: Strand = serde_json::from_value(current_value.clone())
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        if current.id.as_ref() != Some(&self.strand_id)
            || current.state != Some(ObjectState::Active)
        {
            return Err(WireError::Protocol(
                "Chat order target is absent or inactive".into(),
            ));
        }
        let digest =
            arkret_canonical::sha256_digest(arkret_canonical::canonical_json_bytes(current_value)?);
        if self
            .expected_state_digest
            .as_ref()
            .map(|value| value.as_str())
            != Some(digest.as_str())
        {
            return Err(WireError::Protocol(
                "Chat order expected_state_digest differs from current".into(),
            ));
        }
        if op.op() == PatchOpKind::Set {
            let post = self
                .patch
                .apply_for_typed_target(current_value, self.strand_id.as_str())?;
            let next: Strand = serde_json::from_value(post)
                .map_err(|error| WireError::Protocol(error.to_string()))?;
            if !current.is_active_chat() || !next.is_active_chat() {
                return Err(WireError::Protocol(
                    "Chat order set requires discussion-primary Chat".into(),
                ));
            }
        } else if current.chat_rank.is_none() {
            return Err(WireError::Protocol(
                "Chat order unset requires an existing rank".into(),
            ));
        }
        Ok(())
    }

    /// Classify, reorder, or unclassify a Chat using the exact observed current digest.
    pub fn for_topic(
        strand_id: StrandId,
        topic: Option<StrandTopic>,
        expected_state_digest: Hash,
    ) -> Result<Self> {
        let op = match topic {
            Some(topic) => PatchOp::set(
                serde_json::to_value(topic).map_err(|e| WireError::Protocol(e.to_string()))?,
            ),
            None => PatchOp::unset(),
        };
        let mut patch = Patch::new();
        patch.insert_op("topic", op)?;
        let payload = Self {
            participant_authority_digest: None,
            audience_revision: None,
            strand_id,
            patch,
            expected_state_digest: Some(expected_state_digest),
            expected_synthesis_commit_id: None,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn validate(&self) -> Result<()> {
        if self.audience_revision.is_some() != self.participant_authority_digest.is_some() {
            return Err(WireError::Protocol(
                "incomplete Sidecar audience evidence".into(),
            ));
        }
        validate_patch_semantic_safety(&self.patch)?;
        for (path, op) in self.patch.iter() {
            let root = path.split('.').next().unwrap_or(path);
            if !(matches!(
                root,
                "schema_refs" | "agent_participation" | "metadata" | "content"
            ) || matches!(
                path.as_str(),
                "topic"
                    | "encrypted_metadata"
                    | "encrypted_content"
                    | "chat_rank"
                    | "tracks.synthesis.content"
                    | "tracks.synthesis.encrypted_content"
            )) || arkret_wire::patch::reducer_managed_patch_reason("strand", path).is_some()
            {
                return Err(WireError::Protocol(format!(
                    "Strand update patch path is forbidden: {path}"
                )));
            }
            if arkret_wire::forbidden_wire::forbidden_patch_entry(
                &arkret_wire::EventKind::StrandUpdate,
                path,
                &serde_json::to_value(op).map_err(|e| WireError::Protocol(e.to_string()))?,
            ) {
                return Err(WireError::Protocol("schema_violation".into()));
            }
            if matches!(path.as_str(), "content" | "tracks.synthesis.content")
                && let Some(value) = op.value()
            {
                crate::events_payloads::ContentBlock::from_value(value.clone())?
                    .validate_media_carrier(false)?;
            }
        }
        if self.writes_synthesis() != self.expected_synthesis_commit_id.is_some() {
            return Err(WireError::Protocol(
                "Synthesis body writes require exactly one explicit nullable Commit comparison"
                    .into(),
            ));
        }
        for (path, op) in self
            .patch
            .iter()
            .filter(|(path, _)| path.as_str() == "chat_rank" || path.starts_with("chat_rank."))
        {
            if path != "chat_rank" || self.expected_state_digest.is_none() {
                return Err(WireError::Protocol(
                    "Chat rank requires whole-field CAS".into(),
                ));
            }
            match op {
                PatchOp::Explicit {
                    op: PatchOpKind::Set,
                    value: Some(Value::String(rank)),
                } => validate_chat_rank(rank)?,
                PatchOp::Explicit {
                    op: PatchOpKind::Unset,
                    value: None,
                } => {}
                _ => {
                    return Err(WireError::Protocol(
                        "Chat rank requires explicit set or unset".into(),
                    ));
                }
            }
        }
        for (path, op) in self
            .patch
            .iter()
            .filter(|(path, _)| path.as_str() == "topic" || path.starts_with("topic."))
        {
            if path != "topic" || self.expected_state_digest.is_none() {
                return Err(WireError::Protocol(
                    "Topic update requires whole-field CAS".into(),
                ));
            }
            match op {
                PatchOp::Explicit {
                    op: PatchOpKind::Set,
                    value: Some(value),
                } => {
                    serde_json::from_value::<StrandTopic>(value.clone())
                        .map_err(|e| WireError::Protocol(e.to_string()))?;
                }
                PatchOp::Explicit {
                    op: PatchOpKind::Unset,
                    value: None,
                } => {}
                _ => {
                    return Err(WireError::Protocol(
                        "Topic update requires explicit set or unset".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn validate_tracks_update(&self) -> Result<()> {
        self.patch.validate()?;
        if self.expected_synthesis_commit_id.is_some()
            || self.audience_revision.is_some()
            || self.participant_authority_digest.is_some()
        {
            return Err(WireError::Protocol(
                "content evidence on a track configuration update".into(),
            ));
        }
        for (path, _) in self.patch.iter() {
            let mut parts = path.split('.');
            let valid = parts.next() == Some("tracks")
                && matches!(parts.next(), Some("discussion" | "synthesis"))
                && match parts.next() {
                    Some("enabled" | "primary" | "profile") => parts.next().is_none(),
                    Some("metadata") => parts.all(|s| {
                        s.len() <= 64
                            && s.starts_with(|c: char| c.is_ascii_lowercase())
                            && s.bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    }),
                    _ => false,
                };
            if !valid {
                return Err(WireError::Protocol(
                    "invalid track configuration path".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn writes_synthesis(&self) -> bool {
        self.patch.iter().any(|(path, _)| {
            matches!(
                path.as_str(),
                "tracks.synthesis.content" | "tracks.synthesis.encrypted_content"
            )
        })
    }

    pub fn for_synthesis(
        strand_id: StrandId,
        patch: Patch,
        expected_commit_id: Option<StreamCommitId>,
    ) -> Result<Self> {
        let payload = Self {
            participant_authority_digest: None,
            audience_revision: None,
            strand_id,
            patch,
            expected_state_digest: None,
            expected_synthesis_commit_id: Some(expected_commit_id),
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Pure slot comparison; the authority independently checks current writer rights.
    pub fn validate_synthesis_update(&self, current: &Strand) -> Result<()> {
        self.validate()?;
        let Some(expected) = &self.expected_synthesis_commit_id else {
            return Ok(());
        };
        if current.id.as_ref() != Some(&self.strand_id)
            || current.state != Some(ObjectState::Active)
            || !current
                .tracks
                .get("synthesis")
                .is_some_and(|track| track.enabled != Some(false))
            || expected.as_ref()
                != current
                    .synthesis_revision
                    .as_ref()
                    .map(|revision| &revision.commit_id)
        {
            return Err(WireError::Protocol(
                "Synthesis target, enabled track or independent revision changed".into(),
            ));
        }
        Ok(())
    }

    pub fn for_strand(strand_id: StrandId, patch: Patch) -> Result<Self> {
        let payload = Self {
            participant_authority_digest: None,
            audience_revision: None,
            strand_id,
            patch,
            expected_state_digest: None,
            expected_synthesis_commit_id: None,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("strand patch payload serialize: {err}")))
    }
}
fn deserialize_position_preimage<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<StrandPositionCurrent>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    StrandPositionCurrent::deserialize(deserializer).map(Some)
}

impl StrandMovePayload {
    pub fn new(
        board_space_id: SpaceId,
        strand_id: StrandId,
        target_space_id: SpaceId,
        rank: impl Into<String>,
    ) -> Self {
        Self {
            board_space_id,
            strand_id,
            target_space_id: Some(target_space_id),
            rank: Some(rank.into()),
            from_space_id: None,
            expected_position: None,
        }
    }

    /// Remove only the board position that was actually observed.
    pub fn clear(
        board_space_id: SpaceId,
        strand_id: StrandId,
        expected_position: StrandPositionCurrent,
    ) -> Self {
        Self {
            board_space_id,
            strand_id,
            target_space_id: None,
            rank: None,
            from_space_id: None,
            expected_position: Some(Some(expected_position)),
        }
    }

    pub fn with_from_space_id(mut self, from_space_id: SpaceId) -> Self {
        self.from_space_id = Some(from_space_id);
        self
    }

    /// Place only if the Strand still has no position on this board.
    pub fn with_expected_absence(mut self) -> Self {
        self.expected_position = Some(None);
        self
    }

    pub fn with_expected_position(mut self, expected: StrandPositionCurrent) -> Self {
        self.expected_position = Some(Some(expected));
        self
    }

    pub fn validate(&self) -> Result<()> {
        match (&self.target_space_id, &self.rank, &self.expected_position) {
            (Some(_), Some(rank), _) => validate_chat_rank(rank)?,
            (None, None, Some(Some(_))) => {}
            _ => {
                return Err(WireError::Protocol(
                    "placement needs a rank and clearing needs an exact preimage without rank"
                        .into(),
                ));
            }
        }
        if let Some(expected) = &self.expected_position {
            if let Some(previous) = expected {
                validate_chat_rank(&previous.rank)?;
            }
            if self.from_space_id.as_ref().is_some_and(|source| {
                expected.as_ref().map(|position| &position.list_space_id) != Some(source)
            }) {
                return Err(WireError::Protocol(
                    "source list differs from the position preimage".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("strand move payload serialize: {err}")))
    }
}

impl StrandReorderPayload {
    pub fn new(
        board_space_id: SpaceId,
        strand_id: StrandId,
        space_id: SpaceId,
        rank: impl Into<String>,
    ) -> Self {
        Self {
            board_space_id,
            strand_id,
            space_id,
            rank: rank.into(),
            expected_position: None,
        }
    }

    pub fn with_expected_position(mut self, expected: StrandPositionCurrent) -> Self {
        self.expected_position = Some(expected);
        self
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("strand reorder payload serialize: {err}")))
    }
}

fn deserialize_required_watch_level<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<StrandWatchLevel>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<StrandWatchLevel>::deserialize(deserializer)
}

fn deserialize_watch_preimage<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<StrandWatchValue>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    StrandWatchValue::deserialize(deserializer).map(Some)
}

impl StrandWatchSetPayload {
    /// Set a concrete watch level. `level_public` opts the level into
    /// non-self projection (ignored for `muted` by the reducer).
    pub fn set(strand_id: StrandId, level: StrandWatchLevel, level_public: Option<bool>) -> Self {
        Self {
            strand_id,
            level: Some(level),
            level_public,
            expected_value: None,
        }
    }

    /// Clear the watch cell (`level: null`). Per the schema `allOf`,
    /// `level_public` is forced off on this path.
    pub fn clear(strand_id: StrandId) -> Self {
        Self {
            strand_id,
            level: None,
            level_public: None,
            expected_value: None,
        }
    }

    /// Compare the complete written value, including an explicitly cleared cell.
    /// Omission remains reserved for a Station-confirmed never-written cell.
    pub fn with_expected_value(mut self, expected: StrandWatchValue) -> Self {
        self.expected_value = Some(expected);
        self
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self).map_err(|err| {
            WireError::Protocol(format!("strand watch set payload serialize: {err}"))
        })
    }
}

#[cfg(test)]
mod position_preimage_tests {
    use serde_json::json;

    use super::{StrandMovePayload, StrandReorderPayload};

    #[test]
    fn clear_position_round_trips_with_its_whole_preimage_and_no_rank() {
        let board = "ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
        let strand = "ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
        let preimage = json!({"list_space_id":"ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G","rank":"a0"});
        let clear = StrandMovePayload::clear(
            arkret_wire::SpaceId::new(board).unwrap(),
            arkret_wire::StrandId::new(strand).unwrap(),
            serde_json::from_value(preimage.clone()).unwrap(),
        );
        let wire = json!({"board_space_id":board,"strand_id":strand,"target_space_id":null,"expected_position":preimage});
        assert_eq!(clear.to_value().unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<StrandMovePayload>(wire).unwrap(),
            clear
        );
    }

    #[test]
    fn move_can_compare_absence_and_reorder_compares_a_complete_position() {
        let board = "ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
        let strand = "ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
        let mut move_wire =
            json!({"board_space_id":board,"strand_id":strand,"target_space_id":board,"rank":"b0"});
        let mut reorder_wire =
            json!({"board_space_id":board,"strand_id":strand,"space_id":board,"rank":"b0"});
        assert!(
            serde_json::from_value::<StrandMovePayload>(move_wire.clone())
                .unwrap()
                .expected_position
                .is_none()
        );
        assert!(
            serde_json::from_value::<StrandReorderPayload>(reorder_wire.clone())
                .unwrap()
                .expected_position
                .is_none()
        );
        for preimage in [
            json!({"list_space_id":board,"rank":"a0"}),
            json!({"rank":"a0"}),
            json!(null),
            json!({"space_id":board,"rank":"a0"}),
            json!({"list_space_id":board,"rank":"a0","relation_id":"ak:relation:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"}),
        ] {
            let valid =
                preimage.get("list_space_id").is_some() && preimage.as_object().unwrap().len() == 2;
            move_wire["expected_position"] = preimage.clone();
            reorder_wire["expected_position"] = preimage;
            assert_eq!(
                serde_json::from_value::<StrandMovePayload>(move_wire.clone()).is_ok(),
                valid || move_wire["expected_position"].is_null()
            );
            assert_eq!(
                serde_json::from_value::<StrandReorderPayload>(reorder_wire.clone()).is_ok(),
                valid
            );
        }
    }
}

include!("generated/strand_contracts.rs");

#[test]
fn default_pointer_preserves_omission_and_explicit_null() {
    let strand_value = serde_json::json!("ak:strand:AVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR");
    for strand_json in [strand_value, Value::Null] {
        let mut payload = serde_json::json!({
            "strand_id": strand_json
        });
        for expected in [None, Some(None)] {
            let parsed: RealmSetDefaultStrandPayload =
                serde_json::from_value(payload.clone()).unwrap();
            assert_eq!(parsed.strand_id.is_some(), !payload["strand_id"].is_null());
            assert_eq!(parsed.expected_default_strand_id, expected);
            assert_eq!(serde_json::to_value(parsed).unwrap(), payload);
            payload["expected_default_strand_id"] = Value::Null;
        }
    }
    assert!(
        serde_json::from_value::<RealmSetDefaultStrandPayload>(serde_json::json!({
            "realm_id": "ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P"
        }))
        .is_err()
    );
}
