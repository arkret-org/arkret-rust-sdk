//! Object and productivity schema artifact counterparts.

use std::collections::BTreeMap;

use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_wire::SchemaId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events_payloads::ContentBlock;
use crate::objects::productivity::{
    BlindIndexQuery, EncryptedIndexManifest, PinAddPayload, PinRemovePayload, PinReorderPayload,
    SearchPolicy,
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
    BlindIndexQuery(BlindIndexQuery),
    SearchPolicy(SearchPolicy),
}

impl StationSearchArtifacts {
    pub const SCHEMA: &'static str = SchemaId::SEARCH_SERVICE_V1;
}

include!("generated/object_facets_contracts.rs");
