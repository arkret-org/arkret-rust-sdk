//! Effective capability-grant listing wire DTOs.

use arkret_canonical::Timestamp;
use arkret_wire::{CurrentRevision, Hash};
use serde::{Deserialize, Deserializer, Serialize};

use crate::governance::grant_constraint::CapabilityGrant;

/// One active effective grant and the exact revision of the same
/// `capability_grant` current result, read atomically by the governing Station.
///
/// The revision is the only valid CAS basis for subject-authored capability
/// relinquishment. Clients must not substitute the surrounding list digest,
/// an Event ID, or locally folded history.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveCapabilityGrantView {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub grant: CapabilityGrant,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revision: CurrentRevision,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EffectiveCapabilityGrantViewWire {
    grant: CapabilityGrant,
    revision: CurrentRevision,
}

impl<'de> Deserialize<'de> for EffectiveCapabilityGrantView {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = EffectiveCapabilityGrantViewWire::deserialize(deserializer)?;
        if wire.grant.status != crate::governance::grant_constraint::CapabilityGrantStatus::Active {
            return Err(serde::de::Error::custom(
                "effective capability row must carry an active grant",
            ));
        }
        Ok(Self {
            grant: wire.grant,
            revision: wire.revision,
        })
    }
}

/// Atomic subject-visible snapshot returned by the governing Station.
///
/// Each entry is an [`EffectiveCapabilityGrantView`]. `state_digest` binds the
/// complete list snapshot and is not a per-grant revision or authoring basis.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveGrantSnapshot {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub grants: Vec<EffectiveCapabilityGrantView>,
    pub state_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub evaluated_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}
