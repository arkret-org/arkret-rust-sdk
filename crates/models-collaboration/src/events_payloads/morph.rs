//! Morph event payloads.

use arkret_wire::{Hash, MorphId, Patch, Result, WireError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::internal_prelude::*;

/// Create carries the materialized Morph shape except for the derived ID
/// and the business stage first initialized by a separate event.
mod create_object {
    use super::*;

    fn validate(object: &Morph) -> std::result::Result<(), &'static str> {
        if object.id.is_some() {
            return Err(ReasonCode::OBJECT_ID_NOT_EVENT_DERIVED);
        }
        if object.stage.is_some() || object.stage_changed_at.is_some() {
            return Err("stage and stage_changed_at are forbidden on Morph create");
        }
        Ok(())
    }

    pub(super) fn serialize<S: serde::Serializer>(
        object: &Morph,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        validate(object).map_err(serde::ser::Error::custom)?;
        object.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Morph, D::Error> {
        let object = Morph::deserialize(deserializer)?;
        validate(&object).map_err(serde::de::Error::custom)?;
        Ok(object)
    }
}

/// Payload for `ak.morph.update`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MorphUpdatePayload {
    pub morph_id: MorphId,
    pub patch: Patch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_state_digest: Option<Hash>,
}

impl MorphUpdatePayload {
    pub fn for_morph(morph_id: MorphId, patch: Patch) -> Result<Self> {
        validate_morph_update_patch(&patch)?;
        Ok(Self {
            morph_id,
            patch,
            expected_state_digest: None,
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_morph_update_patch(&self.patch)
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("morph update payload serialize: {err}")))
    }
}

fn validate_morph_update_patch(patch: &Patch) -> Result<()> {
    patch.validate()?;
    for (path, _) in patch.iter() {
        if matches!(
            path.as_str(),
            "morph_kind" | "schema_refs" | "stage" | "stage_changed_at"
        ) {
            return Err(WireError::Protocol(
                "morph update patch targets create-locked or single-sourced field".to_owned(),
            ));
        }
    }
    Ok(())
}

include!("generated/morph_contracts.rs");
