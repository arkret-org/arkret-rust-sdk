//! Reaction event payloads and the `message_reactions` typed current value.

use crate::internal_prelude::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReactionPayloadWire {
    target_ref: ObjectRef,
    key: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    annotation: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    encrypted_payload: Option<EncryptedEnvelope>,
}

impl ReactionPayload {
    /// The schema bounds: a formal `object_ref` target, a 1..=128 character
    /// key, an annotation of at most 2048 characters, and no outer annotation
    /// beside an `encrypted_payload`. Encrypted routing metadata must bind
    /// the same key and Message create Event as the outer payload.
    pub fn validate(&self) -> Result<()> {
        validate_reaction_fields(
            &self.target_ref,
            &self.key,
            &self.annotation,
            &self.encrypted_payload,
        )
    }
}

impl<'de> Deserialize<'de> for ReactionPayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = ReactionPayloadWire::deserialize(deserializer)?;
        let payload = Self {
            target_ref: wire.target_ref,
            key: wire.key,
            annotation: wire.annotation,
            encrypted_payload: wire.encrypted_payload,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageReactionsCurrentValueWire {
    entries: Vec<ReactionCurrentEntry>,
}

impl MessageReactionsCurrentValue {
    /// Install one complete active value, already sorted by full ActorId JCS
    /// bytes and then key UTF-8 bytes. This does not merge historical fragments.
    pub fn new(entries: Vec<ReactionCurrentEntry>) -> Result<Self> {
        let mut previous = None;
        for entry in &entries {
            entry
                .actor_id
                .validate()
                .map_err(|error| invalid(&error.to_string()))?;
            if !(1..=128).contains(&entry.key.chars().count()) {
                return Err(invalid("message_reactions key must be 1..=128 characters"));
            }
            let key = (
                arkret_canonical::canonical_json_bytes(&entry.actor_id)
                    .map_err(|error| invalid(&error.to_string()))?,
                entry.key.as_bytes().to_vec(),
            );
            if previous.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(invalid(
                    "message_reactions actor/key entries are not sorted and unique",
                ));
            }
            previous = Some(key);
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[ReactionCurrentEntry] {
        &self.entries
    }

    pub fn into_entries(self) -> Vec<ReactionCurrentEntry> {
        self.entries
    }

    /// The target is carried only by the complete outer selector.
    pub fn validate_for_target(&self, target_ref: &str) -> Result<()> {
        if !is_object_ref(target_ref) {
            return Err(invalid(
                "message_reactions target is not a formal object_ref",
            ));
        }
        Ok(())
    }

    /// Validate a complete trusted row against its atomic stream cut. The
    /// caller binds the authenticated account/scope/selector and atomically
    /// persists the value and checkpoint; history scans never call this as a
    /// reducer. No old Event or historical key is fetched by this method.
    pub fn validate_installation(
        &self,
        target_ref: &str,
        stream: &StreamRef,
        revision: &CurrentRevision,
        head: &CommitStreamHead,
        previous: Option<(&Self, &CurrentRevision)>,
    ) -> Result<()> {
        self.validate_for_target(target_ref)?;
        if &head.stream_ref != stream
            || revision.stream_position > head.stream_position
            || (revision.stream_position == head.stream_position
                && revision.commit_id != head.commit_id)
            || (revision.commit_id == head.commit_id
                && revision.stream_position != head.stream_position)
        {
            return Err(invalid(
                "message_reactions row does not match its stream cut",
            ));
        }
        for entry in &self.entries {
            let source = &entry.source;
            if &source.stream_ref != stream
                || source.stream_position > revision.stream_position
                || ((source.stream_position == revision.stream_position)
                    != (source.commit_id == revision.commit_id))
            {
                return Err(invalid(
                    "message_reactions active source exceeds or differs from its row",
                ));
            }
        }
        if let Some((prior, prior_revision)) = previous {
            if revision.stream_position < prior_revision.stream_position {
                return Err(invalid("message_reactions current revision rollback"));
            }
            if (revision.stream_position == prior_revision.stream_position)
                != (revision.commit_id == prior_revision.commit_id)
            {
                return Err(invalid("message_reactions current revision equivocation"));
            }
            if revision == prior_revision
                && arkret_canonical::canonical_json_bytes(self)
                    .map_err(|error| invalid(&error.to_string()))?
                    != arkret_canonical::canonical_json_bytes(prior)
                        .map_err(|error| invalid(&error.to_string()))?
            {
                return Err(invalid(
                    "message_reactions same revision has different value",
                ));
            }
        }
        Ok(())
    }
}

impl ReactionCurrentEntry {
    /// Check an available original's exact binding. Native producer/authority
    /// verification and historical-read permission remain the caller's gates;
    /// this method does not turn metadata into an Event, signer key or AEAD proof.
    pub fn validate_source_binding(
        &self,
        target_ref: &str,
        original: &CommittedEventFullView,
    ) -> Result<()> {
        let event = &original.event;
        let commit = &original.commit;
        if event.kind != EventKind::ReactionAdd
            || event.actor_id != self.actor_id
            || event.payload.get("target_ref").and_then(Value::as_str) != Some(target_ref)
            || event.payload.get("key").and_then(Value::as_str) != Some(self.key.as_str())
            || event.event_id != self.source.event_id
            || commit.event_ref != event.event_id
            || commit.commit_id != self.source.commit_id
            || commit.stream_ref != self.source.stream_ref
            || commit.stream_position != self.source.stream_position
            || event
                .stream_ref()
                .map_err(|error| invalid(&error.to_string()))?
                != commit.stream_ref
        {
            return Err(invalid(
                "message_reactions source is not the exact accepted active add",
            ));
        }
        commit
            .validate_content_address()
            .map_err(|error| invalid(&error.to_string()))?;
        event
            .verify_event_id_matches_content_with_digest_suite(
                event
                    .event_id
                    .event_digest()
                    .digest_suite()
                    .map_err(|error| invalid(&error.to_string()))?,
            )
            .map_err(|error| invalid(&error.to_string()))?;
        Ok(())
    }
}

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

impl<'de> Deserialize<'de> for MessageReactionsCurrentValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = MessageReactionsCurrentValueWire::deserialize(deserializer)?;
        Self::new(wire.entries).map_err(serde::de::Error::custom)
    }
}

include!("generated/reaction_contracts.rs");

fn validate_reaction_fields(
    target_ref: &ObjectRef,
    key: &str,
    annotation: &Option<String>,
    encrypted_payload: &Option<EncryptedEnvelope>,
) -> Result<()> {
    if !is_object_ref(target_ref) {
        return Err(WireError::Protocol(
            "reaction target_ref is not a formal object_ref".to_owned(),
        ));
    }
    if !(1..=128).contains(&key.chars().count()) {
        return Err(WireError::Protocol(
            "reaction key must be 1..=128 characters".to_owned(),
        ));
    }
    if annotation
        .as_ref()
        .is_some_and(|annotation| annotation.chars().count() > 2048)
    {
        return Err(WireError::Protocol(
            "reaction annotation exceeds 2048 characters".to_owned(),
        ));
    }
    if encrypted_payload.is_some() && annotation.is_some() {
        return Err(WireError::Protocol(
            "an encrypted reaction carries its annotation inside encrypted_payload".to_owned(),
        ));
    }
    if let Some(envelope) = &encrypted_payload {
        envelope.validate()?;
        if envelope.content_type != "application/json" {
            return Err(WireError::Protocol(
                "an encrypted reaction requires application/json".to_owned(),
            ));
        }
        if !fixed_base64url_token(key, 43) {
            return Err(WireError::Protocol(
                "an encrypted reaction outer key must be a 43-char unpadded base64url HMAC tag"
                    .to_owned(),
            ));
        }
        let routing = envelope
            .encryption_context
            .routing_context()
            .ok_or_else(|| {
                WireError::Protocol("an encrypted reaction requires its routing context".to_owned())
            })?;
        let message = MessageId::new(target_ref.as_str())?;
        if key != routing.routing_tag.as_str() || message != routing.target_ref {
            return Err(WireError::Protocol(
                "encrypted reaction routing metadata differs from its outer key or target"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReactionRemovePayloadWire {
    target_ref: ObjectRef,
    key: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    annotation: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    encrypted_payload: Option<EncryptedEnvelope>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    reaction_actor_id: Option<ActorId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    expected_reaction_event_id: Option<EventId>,
}

impl ReactionRemovePayload {
    pub fn validate(&self) -> Result<()> {
        validate_reaction_fields(
            &self.target_ref,
            &self.key,
            &self.annotation,
            &self.encrypted_payload,
        )?;
        if self.reaction_actor_id.is_some() && self.expected_reaction_event_id.is_none() {
            return Err(WireError::Protocol(
                "moderated reaction removal requires both reaction_actor_id and expected_reaction_event_id"
                    .into(),
            ));
        }
        if self.expected_reaction_event_id.is_some()
            && (self.annotation.is_some() || self.encrypted_payload.is_some())
        {
            return Err(WireError::Protocol(
                "exact source-bound reaction removal references an active source and carries no new reaction content"
                    .into(),
            ));
        }
        Ok(())
    }
}

fn validate_plaintext_fields(key: &str, annotation: Option<&str>) -> Result<()> {
    if !(1..=128).contains(&key.chars().count())
        || !arkret_canonical::canonical::is_nfc(key)
        || fixed_base64url_token(key, 43)
    {
        return Err(WireError::Protocol(
                "encrypted reaction plaintext key must be a 1..=128 NFC emoji or short tag, never a 43-char routing tag"
                    .to_owned(),
            ));
    }
    if let Some(annotation) = annotation
        && (annotation.chars().count() > 2048 || !arkret_canonical::canonical::is_nfc(annotation))
    {
        return Err(WireError::Protocol(
            "encrypted reaction plaintext annotation must be NFC and at most 2048 characters"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Counterpart: `event-payload.schema.json#/$defs/reaction_add_encrypted_payload_plaintext`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ReactionAddEncryptedPayloadPlaintext {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReactionAddEncryptedPayloadPlaintextWire {
    key: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    annotation: Option<String>,
}

impl ReactionAddEncryptedPayloadPlaintext {
    pub fn validate(&self) -> Result<()> {
        validate_plaintext_fields(&self.key, self.annotation.as_deref())
    }

    pub fn validate_for_event_kind(&self, kind: &EventKind, outer_key: &str) -> Result<()> {
        self.validate()?;
        if *kind != EventKind::ReactionAdd || self.key == outer_key {
            return Err(WireError::Protocol(
                "reaction plaintext does not match its Event kind or routing tag".into(),
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ReactionAddEncryptedPayloadPlaintext {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReactionAddEncryptedPayloadPlaintextWire::deserialize(deserializer)?;
        let value = Self {
            key: wire.key,
            annotation: wire.annotation,
        };
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

/// Counterpart: `event-payload.schema.json#/$defs/reaction_remove_encrypted_payload_plaintext`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ReactionRemoveEncryptedPayloadPlaintext {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_add_event_ids: Option<Vec<EventId>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReactionRemoveEncryptedPayloadPlaintextWire {
    key: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    annotation: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    remove_add_event_ids: Option<Vec<EventId>>,
}

impl ReactionRemoveEncryptedPayloadPlaintext {
    pub fn validate(&self) -> Result<()> {
        validate_plaintext_fields(&self.key, self.annotation.as_deref())?;
        if let Some(hints) = &self.remove_add_event_ids
            && (hints.is_empty()
                || hints.len() > 128
                || hints
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != hints.len())
        {
            return Err(WireError::Protocol(
                "encrypted reaction remove_add_event_ids must contain 1..=128 unique EventIds"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_event_kind(&self, kind: &EventKind, outer_key: &str) -> Result<()> {
        self.validate()?;
        if *kind != EventKind::ReactionRemove || self.key == outer_key {
            return Err(WireError::Protocol(
                "reaction plaintext does not match its Event kind or routing tag".into(),
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ReactionRemoveEncryptedPayloadPlaintext {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReactionRemoveEncryptedPayloadPlaintextWire::deserialize(deserializer)?;
        let value = Self {
            key: wire.key,
            annotation: wire.annotation,
            remove_add_event_ids: wire.remove_add_event_ids,
        };
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl From<ReactionPayload> for ReactionRemovePayload {
    fn from(value: ReactionPayload) -> Self {
        Self {
            target_ref: value.target_ref,
            key: value.key,
            annotation: value.annotation,
            encrypted_payload: value.encrypted_payload,
            reaction_actor_id: None,
            expected_reaction_event_id: None,
        }
    }
}

impl<'de> Deserialize<'de> for ReactionRemovePayload {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReactionRemovePayloadWire::deserialize(deserializer)?;
        let value = Self {
            target_ref: wire.target_ref,
            key: wire.key,
            annotation: wire.annotation,
            encrypted_payload: wire.encrypted_payload,
            reaction_actor_id: wire.reaction_actor_id,
            expected_reaction_event_id: wire.expected_reaction_event_id,
        };
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}
