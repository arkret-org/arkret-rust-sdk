//! Strand create payload builder for event drafts.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_models_collaboration::events_payloads::ContentBlock;
use arkret_models_collaboration::objects::profiles::StrandTrack;
use arkret_models_collaboration::objects::strand::StrandMetadata;
use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_models_kernel::governance::agent_participation::AgentParticipationPolicy;
use arkret_wire::{ActorId, ObjectState, RealmId, SchemaId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn now_utc_canonical() -> Timestamp {
    arkret_canonical::normalize_timestamp_canonical(Timestamp::now())
}

/// Closed create object carried by `ak.strand.create`. The Strand id is derived
/// from the create Event, and stage can be initialized only by `ak.strand.stage.set`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrandCreateObject {
    pub schema: String,
    pub realm_id: RealmId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_refs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_participation: Option<AgentParticipationPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<StrandMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_metadata: Option<EncryptedEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_rank: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<ContentBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_content: Option<EncryptedEnvelope>,
    pub tracks: BTreeMap<String, StrandTrack>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<ObjectState>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub state_changed_at: Option<Timestamp>,
    pub created_by: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub updated_at: Option<Timestamp>,
}

impl arkret_models_kernel::events_payloads::object::ProtocolCreateObject for StrandCreateObject {}

impl StrandCreateObject {
    /// Build a create input with no derived id or business stage.
    pub fn new(realm_id: RealmId, created_by: ActorId) -> Self {
        Self {
            schema: SchemaId::STRAND_V1.to_owned(),
            realm_id,
            schema_refs: None,
            agent_participation: None,
            metadata: None,
            encrypted_metadata: None,
            chat_rank: None,
            content: None,
            encrypted_content: None,
            tracks: BTreeMap::new(),
            state: None,
            state_changed_at: None,
            created_by,
            created_at: now_utc_canonical(),
            updated_by: None,
            updated_at: None,
        }
    }

    pub fn with_metadata_title(mut self, title: impl Into<String>) -> Self {
        self.metadata
            .get_or_insert_with(StrandMetadata::default)
            .title = Some(title.into());
        self
    }

    pub fn with_metadata_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata
            .get_or_insert_with(StrandMetadata::default)
            .fields
            .insert(key.into(), value);
        self
    }

    pub fn with_metadata_summary(mut self, summary: impl Into<String>) -> Self {
        self.metadata
            .get_or_insert_with(StrandMetadata::default)
            .summary = Some(summary.into());
        self
    }

    pub fn with_track(mut self, name: impl Into<String>, track: StrandTrack) -> Self {
        self.tracks.insert(name.into(), track);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strand_create_object_omitted_updated_at_round_trip() {
        let object = StrandCreateObject::new(
            RealmId::new("ak:realm:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
            ActorId::service(
                arkret_wire::DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap(),
            ),
        );

        let serialized = serde_json::to_value(&object).unwrap();
        assert!(!serialized.as_object().unwrap().contains_key("updated_at"));

        let restored: StrandCreateObject = serde_json::from_value(serialized).unwrap();
        assert!(restored.updated_at.is_none());
        assert_eq!(restored.realm_id, object.realm_id);
    }
}
