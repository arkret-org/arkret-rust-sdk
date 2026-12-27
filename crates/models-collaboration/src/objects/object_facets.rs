//! Object and productivity schema artifact counterparts.

use std::collections::BTreeMap;

use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_wire::SchemaId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::ContentBlock;
use crate::objects::productivity::{
    EncryptedIndexManifest, PinAddPayload, PinRemovePayload, PinReorderPayload, SearchPolicy,
};

/// Counterpart for `spec/v1/artifacts/schemas/pin.schema.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Pin {
    PinAddPayload(Box<PinAddPayload>),
    PinRemovePayload(PinRemovePayload),
    PinReorderPayload(PinReorderPayload),
}

impl Pin {
    pub const SCHEMA: &'static str = SchemaId::PIN_V1;
}

/// Counterpart for `spec/v1/artifacts/schemas/search-service.schema.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StationSearchArtifacts {
    EncryptedIndexManifest(EncryptedIndexManifest),
    SearchPolicy(SearchPolicy),
}

impl StationSearchArtifacts {
    pub const SCHEMA: &'static str = SchemaId::SEARCH_SERVICE_V1;
}

fn validate_track_metadata(fields: &BTreeMap<String, Value>) -> Result<(), &'static str> {
    if fields.len() > 64
        || fields.keys().any(|key| {
            key.len() > 64
                || !key.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                || key.starts_with("encrypted_")
                || key.starts_with("ak_")
                || key.starts_with("x_crit_")
                || matches!(
                    key.as_str(),
                    "members" | "access" | "participants" | "watchers"
                )
        })
    {
        return Err("invalid track metadata fields");
    }
    if arkret_canonical::canonical_json_bytes(fields)
        .map_err(|_| "invalid track metadata")?
        .len()
        > 16384
    {
        return Err("track metadata exceeds canonical byte limit");
    }
    Ok(())
}

arkret_wire::checked_wire_field!(
    track_metadata,
    arkret_canonical::OptionalField<std::collections::BTreeMap<String, serde_json::Value>>,
    super::validate_track_metadata
);

include!("generated/object_facets_contracts.rs");
