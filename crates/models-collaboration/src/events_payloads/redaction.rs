//! Redaction assertions and unsigned projections. Never rewrite signed envelopes.

use arkret_canonical::Timestamp;
use arkret_models_kernel::exact_current_state::CanonicalEventDot;
pub use arkret_wire::caller_preservable_paths;
use arkret_wire::{MessageId, ObjectRef, Result, WireError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::message::MessageRedactPayload;

mod redacted_message {
    use serde::{Deserialize, Serialize};

    use super::super::event_wire::{Message, MessageLifecycleState};

    fn check(value: &Message) -> Result<(), &'static str> {
        if value.state != MessageLifecycleState::Redacted
            || value.revision_root_id.is_none()
            || value.strand_id.is_none()
            || !matches!(value.effective_scope, arkret_wire::ScopeRef::Realm { .. })
        {
            return Err("expected redacted message with revision root");
        }
        Ok(())
    }

    pub(super) fn serialize<S: serde::Serializer>(
        value: &Option<Message>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let message = value
            .as_ref()
            .ok_or_else(|| serde::ser::Error::custom("missing redacted message"))?;
        check(message).map_err(serde::ser::Error::custom)?;
        message.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Message>, D::Error> {
        let message = <Message as Deserialize>::deserialize(deserializer)?;
        check(&message).map_err(serde::de::Error::custom)?;
        Ok(Some(message))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CrossObjectRedactionPayloadWire {
    target_ref: ObjectRef,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    reason: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    preserve: Option<Vec<String>>,
}

impl CrossObjectRedactionPayload {
    /// Reject a Message target: it belongs to `ak.message.redact`.
    pub fn validate(&self) -> Result<()> {
        if !arkret_wire::is_object_ref(self.target_ref.as_str())
            || MessageId::new(self.target_ref.as_str()).is_ok()
        {
            return Err(WireError::Protocol(
                "cross_object_redaction_payload target_ref MUST NOT name a Message".to_owned(),
            ));
        }
        ObjectRedactionAssertionValue::CrossObject(self.clone()).paths()?;
        Ok(())
    }
}

impl<'de> Deserialize<'de> for CrossObjectRedactionPayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = CrossObjectRedactionPayloadWire::deserialize(deserializer)?;
        let payload = Self {
            target_ref: wire.target_ref,
            reason: wire.reason,
            preserve: wire.preserve,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

/// The complete redact payload one `object_redaction` assertion carries
/// (`current-state.schema.json#/$defs/object_redaction_entry`): the
/// Message redact payload for an `ak:message:` subject, the cross-object
/// payload for every other subject.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ObjectRedactionAssertionValue {
    Message(MessageRedactPayload),
    CrossObject(CrossObjectRedactionPayload),
}

fn extension_path(target: &str, path: &str) -> bool {
    let key = if target.starts_with("ak:strand:") {
        path.strip_prefix("metadata.fields.").filter(|k| {
            !matches!(
                *k,
                "stage_reason" | "stage_note" | "stage_explanation" | "stage_comment" | "status"
            )
        })
    } else if target.starts_with("ak:space:") {
        path.strip_prefix("fields.").filter(|k| *k != "rank")
    } else {
        None
    };
    key.is_some_and(|k| {
        k.len() <= 64
            && !k.starts_with("encrypted_")
            && k.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && k.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

fn strict_subset(next: &[String], prior: &[String]) -> bool {
    next.len() < prior.len() && next.iter().all(|p| prior.binary_search(p).is_ok())
}

impl ObjectRedactionAssertionValue {
    fn paths(&self) -> Result<&[String]> {
        let (paths, reason) = match self {
            Self::Message(p) => (p.preserve.as_deref(), p.reason.as_deref()),
            Self::CrossObject(p) => (p.preserve.as_deref(), p.reason.as_deref()),
        };
        let paths = paths.unwrap_or_default();
        let allowed = caller_preservable_paths(self.target_ref());
        if paths.len() > 64
            || paths.windows(2).any(|p| p[0] >= p[1])
            || paths
                .iter()
                .any(|p| !allowed.contains(&p.as_str()) && !extension_path(self.target_ref(), p))
        {
            return Err(WireError::Protocol(
                "redaction_preserve_invalid_path".into(),
            ));
        }
        if reason.is_some_and(|r| {
            r.is_empty()
                || r.chars().count() > 1024
                || r.chars().any(|c| {
                    (c.is_control() && c != '\n')
                        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{feff}')
                })
        }) {
            return Err(WireError::Protocol("invalid audit reason".into()));
        }
        Ok(paths)
    }

    /// The verbatim target spelling this assertion redacts.
    pub fn target_ref(&self) -> &str {
        match self {
            Self::Message(payload) => payload.message_id.as_str(),
            Self::CrossObject(payload) => payload.target_ref.as_str(),
        }
    }
}

fn validate_row_budget(row: &arkret_wire::CurrentState) -> Result<()> {
    if arkret_canonical::canonical_json_bytes(row)?.len() > 1_048_576 {
        return Err(WireError::Protocol(
            arkret_wire::ReasonCode::STATE_ENTRY_LIMIT_EXCEEDED.into(),
        ));
    }
    Ok(())
}

impl ObjectRedactionCurrentValue {
    pub fn tighten(&mut self, entry: ObjectRedactionEntry) -> Result<()> {
        let allowed = caller_preservable_paths(entry.value.target_ref())
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        self.tighten_with_allowed(entry, &allowed)
    }

    /// Pass the verified paths for the subject's committed schema bindings.
    pub fn tighten_with_allowed(
        &mut self,
        entry: ObjectRedactionEntry,
        allowed: &[String],
    ) -> Result<()> {
        let next = entry.value.paths()?;
        if allowed.len() > 64 || next.iter().any(|p| !allowed.contains(p)) {
            return Err(WireError::Protocol(
                "redaction_preserve_invalid_path".into(),
            ));
        }
        if !self.assertions.is_empty()
            && !strict_subset(next, &self.effective_preserve(entry.value.target_ref())?)
        {
            return Err(WireError::Protocol(
                "redaction_preserve_not_strict_subset".into(),
            ));
        }
        let index = self
            .assertions
            .binary_search_by(|r| r.tag_id.cmp(&entry.tag_id))
            .err()
            .ok_or_else(|| WireError::Protocol("duplicate redaction dot".into()))?;
        if let Some(message) = &mut self.redacted_message {
            if !next.iter().any(|p| p == "created_by") {
                message.created_by = None;
            }
            if !next.iter().any(|p| p == "created_at") {
                message.created_at = None;
            }
            if !next.iter().any(|p| p == "updated_by") {
                message.updated_by = None;
            }
            if !next.iter().any(|p| p == "updated_at") {
                message.updated_at = None;
            }
        }
        if let Some(stub) = &mut self.redacted_event_stub {
            if !next.iter().any(|p| p == "actor_id") {
                stub.actor_id = None;
            }
            if !next.iter().any(|p| p == "created_at") {
                stub.created_at = None;
            }
        }
        self.assertions.insert(index, entry);
        Ok(())
    }

    /// Project only the surviving metadata, bound to this assertion cut.
    pub fn event_stub(
        &self,
        original: &arkret_wire::Event,
        redaction_revision: arkret_wire::CurrentRevision,
    ) -> Result<RedactedEventStubView> {
        let keep = self.effective_preserve(original.event_id.as_str())?;
        Ok(RedactedEventStubView {
            event_id: original.event_id.clone(),
            kind: original.kind.clone(),
            scope_ref: original.scope_ref.clone(),
            actor_id: keep
                .iter()
                .any(|key| key == "actor_id")
                .then(|| original.actor_id.clone()),
            created_at: keep
                .iter()
                .any(|key| key == "created_at")
                .then_some(original.created_at),
            redaction_revision,
        })
    }

    /// Validate the closed projection after a reducer binds the accepting revision.
    pub fn validate_at_revision(
        &self,
        target: &str,
        revision: &arkret_wire::CurrentRevision,
    ) -> Result<()> {
        let keep = self.effective_preserve(target)?;
        let invalid = || WireError::Protocol("invalid current redaction projection".into());
        match (
            target.strip_prefix("ak:").and_then(|s| s.split(':').next()),
            &self.redacted_message,
            &self.redacted_event_stub,
        ) {
            (Some("message"), Some(m), None) => {
                let first = self
                    .assertions
                    .iter()
                    .max_by_key(|a| a.value.paths().map_or(0, |p| p.len()))
                    .ok_or_else(invalid)?;
                let preserved = |key: &str| keep.iter().any(|p| p == key);
                // Creation fields always existed. Edit attribution may never have existed.
                if m.id.as_str() != target
                    || m.revision_root_id.as_ref() != Some(&m.id)
                    || m.schema != arkret_wire::SchemaId::MESSAGE_V1
                    || m.redaction_ref.as_ref() != Some(first.tag_id.event_id())
                    || m.strand_id.is_none()
                    || !matches!(m.effective_scope, arkret_wire::ScopeRef::Realm { .. })
                    || !m.extensions.is_empty()
                    || m.created_by.is_some() != preserved("created_by")
                    || m.created_at.is_some() != preserved("created_at")
                    || m.updated_by.is_some() && !preserved("updated_by")
                    || m.updated_at.is_some() && !preserved("updated_at")
                {
                    return Err(invalid());
                }
            }
            (Some("event"), None, Some(stub))
                if stub.event_id.as_str() == target
                    && stub.redaction_revision.commit_id == revision.commit_id
                    && stub.redaction_revision.stream_position == revision.stream_position
                    && stub.actor_id.is_some() == keep.iter().any(|k| k == "actor_id")
                    && stub.created_at.is_some() == keep.iter().any(|k| k == "created_at") =>
            {
                ()
            }
            (Some("event" | "message"), None, None) => return Err(invalid()),
            (_, None, None) if arkret_wire::is_object_ref(target) => (),
            _ => return Err(invalid()),
        }
        // Measure the whole row, including explicit empty preserve lists and
        // the complete attribution, on writes, exact reads and replica installs.
        let row = arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::ObjectRedaction {
                target_ref: target.to_owned(),
            },
            revision: revision.clone(),
            value: serde_json::to_value(self)?,
        };
        validate_row_budget(&row)
    }

    pub fn validate_realm(&self, realm: &arkret_wire::RealmId) -> Result<()> {
        let scope = if let Some(m) = &self.redacted_message {
            Some(m.effective_scope.clone())
        } else {
            self.redacted_event_stub
                .as_ref()
                .map(|s| s.scope_ref.clone())
        };
        if scope.is_some_and(|s| s.realm_id() != Some(realm)) {
            return Err(WireError::Protocol("redaction Realm mismatch".into()));
        }
        Ok(())
    }

    /// The intersection is independent of canonical dot order.
    pub fn effective_preserve(&self, target_ref: &str) -> Result<Vec<String>> {
        self.validate_for_subject(target_ref)?;
        let mut effective = self.assertions[0].value.paths()?.to_vec();
        for entry in &self.assertions[1..] {
            let paths = entry.value.paths()?;
            effective.retain(|path| paths.binary_search(path).is_ok());
        }
        Ok(effective)
    }

    /// Every assertion redacts exactly `target_ref`, the set is non-empty and
    /// its dots are strictly ascending in canonical string order.
    pub fn validate_for_subject(&self, target_ref: &str) -> Result<()> {
        if self.assertions.is_empty() || self.assertions.len() > 65 {
            return Err(WireError::Protocol(
                "object_redaction assertion count outside 1..=65".to_owned(),
            ));
        }
        if self.assertions.iter().any(|entry| {
            entry.tag_id.write_index() != 0
                || entry.value.target_ref() != target_ref
                || matches!(entry.value, ObjectRedactionAssertionValue::Message(_))
                    != target_ref.starts_with("ak:message:")
        }) {
            return Err(WireError::Protocol(
                "object_redaction assertion redacts another subject".to_owned(),
            ));
        }
        if self
            .assertions
            .windows(2)
            .any(|pair| pair[0].tag_id >= pair[1].tag_id)
        {
            return Err(WireError::Protocol(
                "object_redaction dots are not a canonically sorted set".to_owned(),
            ));
        }
        let mut chain = self
            .assertions
            .iter()
            .map(|e| e.value.paths())
            .collect::<Result<Vec<_>>>()?;
        chain.sort_unstable_by_key(|paths| paths.len());
        if chain.windows(2).any(|p| !strict_subset(p[0], p[1])) {
            return Err(WireError::Protocol(
                "redaction_preserve_not_strict_subset".into(),
            ));
        }
        Ok(())
    }
}

pub const REDACTED_MESSAGE_STATE: &str = "redacted";

/// Replace an unsigned object or projected state value, never a signed Event.
/// The event caller adds the assertion row's redaction_revision separately.
pub fn project_redacted_object(
    value: &mut Value,
    target_ref: &str,
    preserve: &[String],
    changed_at: &str,
    event_id: &str,
) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    let kind = target_ref.split(':').nth(1).unwrap_or_default();
    let system: &[&str] = match kind {
        "message" => &[
            "effective_scope",
            "strand_id",
            "revision_root_id",
            "redaction_event_id",
        ],
        "strand" => &[
            "realm_id",
            "schema_refs",
            "stage",
            "stage_changed_at",
            "synthesis_revision",
            "tracks",
        ],
        "space" => &["realm_id", "kind", "parent_space_id", "rank", "schema_refs"],
        "relation" => &[
            "realm_id",
            "relation_kind",
            "effective_scope",
            "from_ref",
            "to_ref",
            "rank",
        ],
        "actor_profile" => &[
            "principal_id",
            "actor_kind",
            "realm_id",
            "accountable_principal_ids",
        ],
        "event" => &["event_id", "kind", "scope_ref"],
        _ => {
            obj.clear();
            return;
        }
    };
    let mut fields = Map::new();
    for path in preserve.iter().filter(|p| extension_path(target_ref, p)) {
        let mut v: Option<&Value> = None;
        for (i, key) in path.split('.').enumerate() {
            v = if i == 0 {
                obj.get(key)
            } else {
                v.and_then(|x| x.get(key))
            };
        }
        if let Some(v) = v {
            fields.insert(path.rsplit('.').next().unwrap().to_owned(), v.clone());
        }
    }
    obj.retain(|k, _| {
        system.contains(&k.as_str())
            || (kind != "event" && matches!(k.as_str(), "schema" | "id" | "state_changed_at"))
            || (caller_preservable_paths(target_ref).contains(&k.as_str()) && preserve.contains(k))
    });
    if kind == "event" {
        return;
    }
    if !fields.is_empty() {
        if kind == "strand" {
            obj.insert("metadata".into(), json!({"fields":fields}));
        } else {
            obj.insert("fields".into(), Value::Object(fields));
        }
    }
    if let Some(tracks) = obj.get_mut("tracks").and_then(Value::as_object_mut) {
        tracks.retain(|name, _| matches!(name.as_str(), "discussion" | "synthesis"));
        for track in tracks.values_mut() {
            if let Some(t) = track.as_object_mut() {
                t.retain(|k, _| k == "primary");
            }
        }
    }
    obj.insert(
        "state".into(),
        json!(if matches!(kind, "relation" | "space") {
            "tombstoned"
        } else {
            "redacted"
        }),
    );
    obj.entry("state_changed_at")
        .or_insert_with(|| json!(changed_at));
    if kind == "message" && !event_id.is_empty() {
        obj.entry("redaction_event_id")
            .or_insert_with(|| json!(event_id));
    }
}

pub fn redaction_tombstone_message_value(
    event: &mut Value,
    redacted_at: Timestamp,
    redaction_ref: Option<&str>,
) {
    project_redacted_object(
        event,
        "ak:message:",
        &[],
        &arkret_canonical::format_timestamp_canonical(redacted_at),
        redaction_ref.unwrap_or_default(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message_id(seed: &[u8]) -> MessageId {
        MessageId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(seed),
        ))
    }

    fn dot(seed: &[u8]) -> String {
        let event_id = arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            arkret_canonical::sha256_bytes(seed),
        );
        format!("{event_id}:0")
    }

    #[test]
    fn current_budget_counts_the_envelope_and_accepts_the_exact_limit() {
        use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState, StreamCommitId};
        // Isolate byte accounting from the narrower semantic input bounds.
        let row = |bytes: usize| CurrentState::Value {
            selector: CurrentSelector::ObjectRedaction {
                target_ref: message_id(b"budget").to_string(),
            },
            revision: CurrentRevision {
                commit_id: StreamCommitId::from_digest([1; 32]),
                stream_position: 1,
            },
            value: json!({"assertions":[], "redacted_message":{"padding":"a".repeat(bytes)}}),
        };
        let overhead = arkret_canonical::canonical_json_bytes(&row(0))
            .unwrap()
            .len();
        validate_row_budget(&row(1_048_576 - overhead)).unwrap();
        assert!(
            matches!(validate_row_budget(&row(1_048_577-overhead)), Err(WireError::Protocol(code)) if code == arkret_wire::ReasonCode::STATE_ENTRY_LIMIT_EXCEEDED)
        );
    }

    #[test]
    fn snapshot_stubs_follow_the_intersection_and_revision() {
        let message = message_id(b"current");
        let target = message.as_str();
        let revision = arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([1; 32]),
            stream_position: 8,
        };
        let mut state:ObjectRedactionCurrentValue=serde_json::from_value(json!({
            "assertions":[{"tag_id":dot(b"first"),"value":{"message_id":message,"preserve":["created_at","created_by"]}}],
            "redacted_message":{"id":message,"schema":"ak.schema.message.v1","revision_root_id":message,
              "effective_scope":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
              "strand_id":"ak:strand:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0",
              "state":"redacted","redaction_event_id":dot(b"first").trim_end_matches(":0"),
              "state_changed_at":"2026-12-24T09:00:00.000Z","created_at":"2026-12-24T08:00:00.000Z",
              "created_by":{"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example.com","station_id":"ak:did_core:web:station.example.com"}}}
        })).unwrap();
        state.validate_at_revision(target, &revision).unwrap();
        for field in ["created_at", "created_by"] {
            let mut missing = state.clone();
            let stub = missing.redacted_message.as_mut().unwrap();
            if field == "created_by" {
                stub.created_by = None;
            } else {
                stub.created_at = None;
            }
            assert!(missing.validate_at_revision(target, &revision).is_err());
        }
        let mut invalid_scope = serde_json::to_value(&state).unwrap();
        invalid_scope["redacted_message"]["effective_scope"]["kind"] = json!("realm_control");
        assert!(serde_json::from_value::<ObjectRedactionCurrentValue>(invalid_scope).is_err());
        assert_eq!(
            arkret_canonical::canonical_json_bytes(state.redacted_message.as_ref().unwrap())
                .unwrap()
                .len(),
            675
        );
        state.tighten(serde_json::from_value(json!({"tag_id":dot(b"later"),"value":{"message_id":message,"preserve":["created_at"]}})).unwrap()).unwrap();
        state.validate_at_revision(target, &revision).unwrap();
        let stub = state.redacted_message.as_mut().unwrap();
        assert!(stub.created_by.is_none() && stub.created_at.is_some());
        stub.edited_at = stub.created_at;
        assert!(state.validate_at_revision(target, &revision).is_err());
        state.redacted_message = None;
        assert!(state.validate_at_revision(target, &revision).is_err());
        let event = message.event_id();
        let mut state:ObjectRedactionCurrentValue=serde_json::from_value(json!({
            "assertions":[{"tag_id":dot(b"first"),"value":{"target_ref":event}}],
            "redacted_event_stub":{"event_id":event,"kind":"ak.message.create",
            "scope_ref":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
            "redaction_revision":revision}
        })).unwrap();
        state
            .validate_at_revision(event.as_str(), &revision)
            .unwrap();
        state
            .redacted_event_stub
            .as_mut()
            .unwrap()
            .redaction_revision
            .stream_position += 1;
        assert!(
            state
                .validate_at_revision(event.as_str(), &revision)
                .is_err()
        );
    }

    #[test]
    fn maximum_actor_stubs_keep_all_authorized_fields_until_tightened() {
        let core = |prefix: &str| format!("{prefix}{}", "x".repeat(512 - prefix.len()));
        let actor = json!({"kind":"account","account_id":{
            "principal_id":core("ak:did_core:web:alice.example:"),"station_id":core("ak:did_core:web:station.example:")}});
        let revision = arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([1; 32]),
            stream_position: 9007199254740991,
        };
        let id = message_id(b"long-stub");
        let scope = json!({"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"});
        let at = "2026-12-24T09:00:00.000Z";
        let mut message:ObjectRedactionCurrentValue=serde_json::from_value(json!({
          "assertions":[{"tag_id":dot(b"created"),"value":{"message_id":id,"preserve":["created_at","created_by","updated_at","updated_by"]}}],
          "redacted_message":{"id":id,"schema":"ak.schema.message.v1","revision_root_id":id,"effective_scope":scope,
            "strand_id":"ak:strand:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0","state":"redacted",
            "redaction_event_id":dot(b"created").trim_end_matches(":0"),"state_changed_at":at,
            "created_at":at,"created_by":actor,"updated_at":at,"updated_by":actor}
        })).unwrap();
        message
            .validate_at_revision(id.as_str(), &revision)
            .unwrap();
        assert_eq!(
            arkret_canonical::canonical_json_bytes(message.redacted_message.as_ref().unwrap())
                .unwrap()
                .len(),
            2776
        );
        message.tighten(serde_json::from_value(json!({"tag_id":dot(b"next"),"value":{"message_id":id,"preserve":["created_by","updated_by"]}})).unwrap()).unwrap();
        message
            .validate_at_revision(id.as_str(), &revision)
            .unwrap();
        let stub = message.redacted_message.unwrap();
        assert_eq!(json!(stub.created_by), actor);
        assert_eq!(json!(stub.updated_by), actor);
        assert!(stub.created_at.is_none() && stub.updated_at.is_none());
        let event = id.event_id();
        let mut current:ObjectRedactionCurrentValue=serde_json::from_value(json!({
          "assertions":[{"tag_id":dot(b"created"),"value":{"target_ref":event,"preserve":["actor_id","created_at"]}}],
          "redacted_event_stub":{"event_id":event,"kind":"ak.realm.governance_station.change",
            "scope_ref":{"kind":"call","parent_scope":scope,"call_id":"ak:call:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},
            "actor_id":actor,"created_at":at,"redaction_revision":revision}
        })).unwrap();
        current
            .validate_at_revision(event.as_str(), &revision)
            .unwrap();
        assert_eq!(
            arkret_canonical::canonical_json_bytes(current.redacted_event_stub.as_ref().unwrap())
                .unwrap()
                .len(),
            1581
        );
        current.tighten(serde_json::from_value(json!({"tag_id":dot(b"next"),"value":{"target_ref":event,"preserve":["actor_id"]}})).unwrap()).unwrap();
        let stub = current.redacted_event_stub.unwrap();
        assert_eq!(json!(stub.actor_id), actor);
        assert!(stub.created_at.is_none());
    }

    #[test]
    fn reject_relisting_even_when_intersection_would_shrink() {
        let target = message_id(b"strict");
        let mut state = ObjectRedactionCurrentValue::default();
        let entry = |n, paths: &[&str]| {
            serde_json::from_value(
                json!({"tag_id":dot(&[n]),"value":{"message_id":target,"preserve":paths}}),
            )
            .unwrap()
        };
        state
            .tighten(entry(0, &["created_at", "created_by", "updated_at"]))
            .unwrap();
        state
            .tighten(entry(1, &["created_by", "updated_at"]))
            .unwrap();
        let before = serde_json::to_value(&state).unwrap();
        assert!(
            matches!(state.tighten(entry(2,&["created_at","updated_at"])),Err(WireError::Protocol(reason)) if reason=="redaction_preserve_not_strict_subset")
        );
        assert_eq!(serde_json::to_value(&state).unwrap(), before);
        state.tighten(entry(3, &["updated_at"])).unwrap();
        state.tighten(entry(4, &[])).unwrap();
    }

    #[test]
    fn maximal_bound_strand_chain_is_order_independent_and_bounded() {
        let target = message_id(b"bound")
            .as_str()
            .replace(":message:", ":strand:");
        let mut allowed: Vec<_> = caller_preservable_paths(&target)
            .iter()
            .map(|s| s.to_string())
            .collect();
        allowed.extend((0..60).map(|i| format!("metadata.fields.f{i:02}{}", "a".repeat(61))));
        allowed.sort();
        let mut state = ObjectRedactionCurrentValue::default();
        for n in (0..=64).rev() {
            let entry:ObjectRedactionEntry=serde_json::from_value(json!({"tag_id":dot(&[n as u8]),"value":{"target_ref":target,"reason":"😀".repeat(1024),"preserve":allowed[..n]}})).unwrap();
            if n == 64 {
                assert!(state.tighten(entry.clone()).is_err());
            }
            state.tighten_with_allowed(entry, &allowed).unwrap();
            assert_eq!(state.effective_preserve(&target).unwrap(), allowed[..n]);
        }
        let row = json!({"selector":{"kind":"object_redaction","target_ref":target},"revision":{"stream_position":9007199254740991u64,"commit_id":format!("ak:stream_commit:{}","A".repeat(44))},"value":state});
        assert!(arkret_canonical::canonical_json_bytes(&row).unwrap().len() < 451 * 1024);
    }

    #[test]
    fn projections_never_merge_old_content_or_invent_attribution() {
        for kind in [
            "event",
            "message",
            "strand",
            "space",
            "relation",
            "actor_profile",
        ] {
            for keep in [vec![], vec!["created_at".to_owned()]] {
                let target = format!("ak:{kind}:{}", "A".repeat(44));
                let mut obj = json!({"created_at":"original","updated_by":"actor","content":"secret","payload":{},"display_name":"user","fields":{"x":1},"metadata":{"fields":{"x":2}},"tracks":{"synthesis":{"primary":true,"content":"private"}}});
                project_redacted_object(&mut obj, &target, &keep, "first", "event");
                assert_eq!(obj.get("created_at").is_some(), !keep.is_empty());
                for k in [
                    "content",
                    "payload",
                    "display_name",
                    "fields",
                    "metadata",
                    "updated_by",
                ] {
                    assert!(obj.get(k).is_none());
                }
                project_redacted_object(&mut obj, &target, &[], "later", "next");
                assert!(obj.get("created_at").is_none());
                if kind != "event" {
                    assert_eq!(obj["state_changed_at"], "first");
                }
                if kind == "strand" {
                    assert_eq!(obj["tracks"], json!({"synthesis":{"primary":true}}));
                }
                if kind == "message" {
                    assert_eq!(obj["redaction_event_id"], "event");
                }
            }
        }
    }

    #[test]
    fn terminal_assertions_keep_signed_shape_and_reject_every_successor() {
        for subject in [
            json!({"message_id":message_id(b"terminal")}),
            json!({"target_ref":dot(b"event").strip_suffix(":0").unwrap()}),
        ] {
            let mut explicit = subject.clone();
            explicit["preserve"] = json!([]);
            let mut nonempty = subject.clone();
            nonempty["preserve"] = json!(["created_at"]);
            for terminal in [&subject, &explicit] {
                let mut value = ObjectRedactionCurrentValue::default();
                let signed = json!({"tag_id":dot(b"first"),"value":terminal});
                value
                    .tighten(serde_json::from_value(signed.clone()).unwrap())
                    .unwrap();
                for next in [&subject, &explicit, &nonempty] {
                    let entry =
                        serde_json::from_value(json!({"tag_id":dot(b"again"),"value":next}))
                            .unwrap();
                    assert!(
                        matches!(value.tighten(entry),Err(WireError::Protocol(code)) if code=="redaction_preserve_not_strict_subset")
                    );
                    assert_eq!(json!(value), json!({"assertions":[signed]}));
                }
            }
        }
    }

    #[test]
    fn preserve_intersection_can_shrink_all_the_way_to_empty() {
        let target = message_id(b"subject");
        let mut value = ObjectRedactionCurrentValue::default();
        let entry = |count: u8| {
            serde_json::from_value(json!({"tag_id":dot(&[count]),"value":{"message_id":target,
            "preserve":(0..count).map(|n|["created_at","created_by","updated_at","updated_by"][n as usize].to_owned()).collect::<Vec<_>>()}}))
            .unwrap()
        };
        for n in (0..=4).rev() {
            value.tighten(entry(n)).unwrap();
        }
        assert_eq!(value.assertions.len(), 5);
        assert!(
            value
                .effective_preserve(target.as_str())
                .unwrap()
                .is_empty()
        );
        assert!(value.tighten(entry(1)).is_err());
        let mut duplicate = entry(0);
        duplicate.tag_id = serde_json::from_value(json!(dot(b"duplicate"))).unwrap();
        assert!(value.tighten(duplicate).is_err());
    }

    #[test]
    fn object_redaction_value_is_a_closed_sorted_set_of_one_subject() {
        let target = message_id(b"redacted message");
        let mut tags = [dot(b"first redact"), dot(b"second redact")];
        tags.sort();
        let wire = json!({"assertions": [
            {"tag_id": tags[0], "value": {"message_id": target, "reason": "spam","preserve":["created_at"]}},
            {"tag_id": tags[1], "value": {"message_id": target}},
        ]});
        let value: ObjectRedactionCurrentValue = serde_json::from_value(wire.clone()).unwrap();
        value.validate_for_subject(target.as_str()).unwrap();
        assert!(matches!(
            value.assertions[0].value,
            ObjectRedactionAssertionValue::Message(_)
        ));
        assert_eq!(serde_json::to_value(&value).unwrap(), wire);
        assert!(
            value
                .validate_for_subject(message_id(b"another message").as_str())
                .is_err()
        );

        let mut unsorted = value;
        unsorted.assertions.reverse();
        assert!(unsorted.validate_for_subject(target.as_str()).is_err());
        assert!(
            ObjectRedactionCurrentValue::default()
                .validate_for_subject(target.as_str())
                .is_err()
        );

        let event_target = dot(b"event target");
        let event_target = event_target.trim_end_matches(":0");
        let cross: ObjectRedactionCurrentValue = serde_json::from_value(json!({"assertions": [
            {"tag_id": tags[0], "value": {"target_ref": event_target, "preserve": ["actor_id", "created_at"]}},
        ]}))
        .unwrap();
        cross.validate_for_subject(event_target).unwrap();
        for invalid in [
            json!({"assertions": [{"tag_id": tags[0], "value": {"target_ref": target}}]}),
            json!({"assertions": [{"tag_id": tags[0].trim_end_matches(":0"), "value": {"message_id": target}}]}),
            json!({"assertions": [{"tag_id": tags[0], "value": {"message_id": target}, "extra": 1}]}),
            json!({"assertions": [], "subject": target}),
        ] {
            assert!(
                serde_json::from_value::<ObjectRedactionCurrentValue>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
    }
}

include!("generated/redaction_contracts.rs");
