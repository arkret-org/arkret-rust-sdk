//! Space event payloads.

use crate::internal_prelude::*;

impl SpaceCreatePayload {
    pub fn new(object: Space) -> Self {
        Self { object }
    }

    /// Serialize the create payload, first re-checking the Space invariants
    /// (`kind` / `title` non-empty, bounded `labels`, `fields.max_active_strand_count`).
    pub fn to_value(&self) -> Result<Value> {
        self.object.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("space create payload serialize: {err}")))
    }
}

/// Counterpart for
/// `spec/v1/artifacts/schemas/event-payload.schema.json#/$defs/space_patch_payload`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "SpacePatchPayloadWire")]
pub struct SpacePatchPayload {
    pub space_id: SpaceId,
    pub patch: Patch,
    pub expected_commit_id: StreamCommitId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpacePatchPayloadWire {
    space_id: SpaceId,
    patch: Patch,
    expected_commit_id: StreamCommitId,
}

impl TryFrom<SpacePatchPayloadWire> for SpacePatchPayload {
    type Error = WireError;
    fn try_from(value: SpacePatchPayloadWire) -> Result<Self> {
        let payload = Self {
            space_id: value.space_id,
            patch: value.patch,
            expected_commit_id: value.expected_commit_id,
        };
        payload.validate()?;
        Ok(payload)
    }
}

impl SpacePatchPayload {
    pub fn validate(&self) -> Result<()> {
        validate_patch_semantic_safety(&self.patch)?;
        for (path, operation) in self.patch.iter() {
            let root = path.split('.').next().unwrap_or(path);
            if !matches!(
                root,
                "kind"
                    | "rank"
                    | "schema_refs"
                    | "title"
                    | "summary"
                    | "labels"
                    | "fields"
                    | "avatar_blob_ref"
                    | "encrypted_metadata"
            ) || path.starts_with("encrypted_metadata.")
                || reducer_managed_patch_reason("space", path).is_some()
                || forbidden_wire::forbidden_patch_entry(
                    &arkret_wire::EventKind::SpaceUpdate,
                    path,
                    &serde_json::to_value(operation)
                        .map_err(|err| WireError::Protocol(err.to_string()))?,
                )
            {
                return Err(WireError::Protocol(format!(
                    "Space update patch path is forbidden: {path}"
                )));
            }
        }
        Ok(())
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self).map_err(|error| WireError::Protocol(error.to_string()))
    }
}

include!("generated/space_contracts.rs");

/// O(1) fixed-size payload for `ak.space.rebalance_ranks`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceRebalanceRanksPayload {
    pub board_space_id: SpaceId,
    pub list_space_id: SpaceId,
    pub expected_card_count: u64,
    pub expected_list_snapshot_digest: Hash,
}

impl SpaceRebalanceRanksPayload {
    pub fn validate(&self) -> Result<()> {
        if self.expected_card_count == 0 || self.expected_card_count > 1_000_000 {
            return Err(WireError::Protocol(
                "expected_card_count must be in 1..=1000000".to_owned(),
            ));
        }
        if !self
            .expected_list_snapshot_digest
            .as_str()
            .starts_with("sha256:")
        {
            return Err(WireError::Protocol(
                "expected_list_snapshot_digest must be a sha256 digest".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn space_update_requires_a_writable_metadata_patch() {
        let id = "ak:space:AYqEzQ3jW02EHkMjxFQTlyeowxPQXJE4fI6JGOnzi23t";
        let commit = "ak:stream_commit:AQTZUQWhSCmw_2KxNPC2Qc-ZVOfu1a07t3-z34n69CW6";
        for invalid in [
            json!({"space_id": id}),
            json!({"space_id": id, "patch": null, "expected_commit_id": commit}),
            json!({"space_id": id, "patch": {"rank": {"$op": "set", "value": "a"}}}),
            json!({"space_id": id, "patch": {"rank": {"$op": "set", "value": "a"}}, "expected_commit_id": null}),
        ] {
            assert!(serde_json::from_value::<SpacePatchPayload>(invalid).is_err());
        }
        let update = json!({
            "space_id": id,
            "patch": {"rank": {"$op": "set", "value": "a"}},
            "expected_commit_id": commit,
        });
        let payload: SpacePatchPayload = serde_json::from_value(update.clone()).unwrap();
        assert_eq!(payload.to_value().unwrap(), update);
    }
}
