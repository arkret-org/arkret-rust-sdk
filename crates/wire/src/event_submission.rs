//! Actor-supplied Event submission bodies for
//! `ak.self.events.command.submit.v1`.
//!
//! A shared durable Event is handed to the current governance Station, which
//! answers with an authority-signed `StreamCommit`. The only submission shape
//! is [`EventAdmissionSubmission`]: these bodies carry producer Events and
//! nothing else, and never a predecessor pointer or stream position of their
//! own.

use serde::{Deserialize, Serialize};

use crate::authority_commit::EventAdmissionSubmission;
use crate::event_envelope::Event;

/// Actor-supplied `ak.self.events.command.submit.v1` input envelope.
///
/// It reuses the complete canonical [`Event`] shape, including the required
/// producer-signed `scope_ref`. Object payload schemas independently forbid an
/// actor-supplied `effective_scope` wherever that name is reserved for a
/// read-only materialized object projection.
// Field declaration order is byte-for-byte the properties order of
// event-envelope.schema.json (a `$ref` to
// the complete event-envelope.schema.json document).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventSubmitEnvelope(pub Event);

impl EventSubmitEnvelope {
    #[must_use]
    pub fn event(&self) -> &Event {
        &self.0
    }

    #[must_use]
    pub fn into_event(self) -> Event {
        self.0
    }

    /// Lift this envelope into the sole Station submission shape.
    #[must_use]
    pub fn into_commit_submission(self) -> EventAdmissionSubmission {
        EventAdmissionSubmission::new(self.0)
    }
}

impl From<Event> for EventSubmitEnvelope {
    fn from(event: Event) -> Self {
        Self(event)
    }
}

impl From<EventSubmitEnvelope> for EventAdmissionSubmission {
    fn from(envelope: EventSubmitEnvelope) -> Self {
        envelope.into_commit_submission()
    }
}

impl From<EventAdmissionSubmission> for EventSubmitEnvelope {
    fn from(submission: EventAdmissionSubmission) -> Self {
        Self(submission.event)
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use serde_json::json;

    use super::*;
    use crate::{DidCoreId, EventKind, RealmId, ScopeRef, test_support};

    fn fixture_event() -> Event {
        let realm_id =
            RealmId::new("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5").unwrap();
        test_support::raw_event_at(
            EventKind::MessageCreate.as_str(),
            ScopeRef::Realm { realm_id },
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            json!({}),
            Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn submit_envelope_round_trips_as_the_complete_event() {
        let envelope = EventSubmitEnvelope::from(fixture_event());
        let encoded = serde_json::to_value(&envelope).unwrap();
        assert!(encoded.get("event").is_none());
        assert_eq!(
            encoded.get("scope_ref").expect("producer-signed scope_ref"),
            &serde_json::to_value(&envelope.event().scope_ref).unwrap()
        );

        let decoded: EventSubmitEnvelope = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn submit_envelope_rejects_unknown_members() {
        let mut encoded = serde_json::to_value(EventSubmitEnvelope::from(fixture_event())).unwrap();
        encoded
            .as_object_mut()
            .unwrap()
            .insert("unregistered_member".to_owned(), json!(1));
        assert!(serde_json::from_value::<EventSubmitEnvelope>(encoded).is_err());
    }

    #[test]
    fn submit_envelope_rejects_a_missing_required_member() {
        for required in ["event_id", "kind", "scope_ref", "actor_id", "payload"] {
            let mut encoded =
                serde_json::to_value(EventSubmitEnvelope::from(fixture_event())).unwrap();
            encoded.as_object_mut().unwrap().remove(required);
            assert!(
                serde_json::from_value::<EventSubmitEnvelope>(encoded).is_err(),
                "{required} must be required"
            );
        }
    }

    #[test]
    fn submit_envelope_is_the_only_commit_submission_shape() {
        let envelope = EventSubmitEnvelope::from(fixture_event());
        let submission = EventAdmissionSubmission::from(envelope.clone());
        assert_eq!(submission.event, *envelope.event());
        assert_eq!(EventSubmitEnvelope::from(submission), envelope);
    }
}
