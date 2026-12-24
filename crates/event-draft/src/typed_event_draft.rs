//! Typed producer-side Event drafting boundaries.

use std::collections::BTreeMap;
use std::marker::PhantomData;

use arkret_canonical::{DigestSuite, Timestamp};
use arkret_wire::{
    ActorId, AppletId, AuthoredEvent, AuthorizationRef,
    ScopeRef, SemanticRef,
};
use serde_json::Value;

use crate::{EventDraftError, EventIntent, EventSpec, Result};

/// A standard Event draft whose kind and payload type are one type-level fact.
pub struct TypedEventDraft<K: EventSpec> {
    scope_ref: ScopeRef,
    actor_id: ActorId,
    payload: K::Payload,
    semantic_refs: Vec<SemanticRef>,
    executed_by: Option<ActorId>,
    authorization_ref: Option<AuthorizationRef>,
    applet_id: Option<AppletId>,
    external_ref: Option<BTreeMap<String, Value>>,
    marker: PhantomData<K>,
}

impl<K: EventSpec> TypedEventDraft<K> {
    pub fn new(scope_ref: ScopeRef, actor_id: ActorId, payload: K::Payload) -> Result<Self> {
        K::validate_for_scope(&payload, &scope_ref).map_err(|error| {
            EventDraftError::Protocol(format!("{} payload invalid: {error}", K::KIND_STR))
        })?;
        Ok(Self {
            scope_ref,
            actor_id,
            payload,
            semantic_refs: Vec::new(),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            marker: PhantomData,
        })
    }

    pub fn with_semantic_refs(mut self, semantic_refs: Vec<SemanticRef>) -> Self {
        self.semantic_refs = semantic_refs;
        self
    }

    pub fn with_semantic_ref(mut self, event_ref: SemanticRef) -> Self {
        self.semantic_refs.push(event_ref);
        self
    }

    pub fn with_executed_by(mut self, executed_by: ActorId) -> Self {
        self.executed_by = Some(executed_by);
        self
    }

    pub fn with_authorization_ref(mut self, authorization_ref: AuthorizationRef) -> Self {
        self.authorization_ref = Some(authorization_ref);
        self
    }

    pub fn with_applet_id(mut self, applet_id: AppletId) -> Self {
        self.applet_id = Some(applet_id);
        self
    }

    pub fn with_external_ref(mut self, external_ref: BTreeMap<String, Value>) -> Self {
        self.external_ref = Some(external_ref);
        self
    }

    /// Erase the marker only after its payload has been validated. Authority
    /// stream position is intentionally not part of this producer draft.
    pub fn into_intent(self, created_at: Timestamp) -> Result<EventIntent> {
        let payload = serde_json::to_value(self.payload)?;
        let Value::Object(payload) = payload else {
            return Err(EventDraftError::Protocol(format!(
                "{} payload must serialize as a JSON object",
                K::KIND_STR
            )));
        };
        Ok(EventIntent::new(
            K::KIND,
            self.scope_ref,
            self.actor_id,
            created_at,
            payload.into_iter().collect(),
        )
        .with_semantic_refs(self.semantic_refs)
        .with_optional_executed_by(self.executed_by)
        .with_optional_authorization_ref(self.authorization_ref)
        .with_optional_applet_id(self.applet_id)
        .with_optional_external_ref(self.external_ref))
    }

    pub fn author_with_digest_suite(
        self,
        created_at: Timestamp,
        digest_suite: DigestSuite,
    ) -> Result<AuthoredEvent> {
        self.into_intent(created_at)?
            .author_with_digest_suite(digest_suite)
    }
}


#[cfg(test)]
mod tests {
    use arkret_models_kernel::events_payloads::DeviceReanchorPayload;
    use arkret_wire::{
        AccountId, DidCoreId,
        RealmId, event_spec,
    };
    use serde_json::json;

    use super::*;
    use crate::EventPayloadExt;

    #[test]
    fn device_reanchor_typed_draft_authors_the_registered_event() {
        // A DTO shape test. Changing the generation invalidates the KAT
        // signature, so this carrier must not be used as verified evidence.
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/crypto-signature-fixture.json")
                .unwrap();
        let mut certificate =
            fixture["transcript_kats"]["ak.endpoint_auth.generation_anchor_pop.v1"]["carrier"]
                .clone();
        certificate["device_generation"] = json!(8);
        certificate["previous_generation_cert_digest"] =
            json!(format!("sha256:{}", "c".repeat(64)));
        certificate["previous_policy_digest"] = json!(format!("sha256:{}", "d".repeat(64)));

        let payload: DeviceReanchorPayload = serde_json::from_value(json!({
            "account_generation_certificate":certificate,
        "recovery_authority_kind": "pcr_policy",
            "recovery_policy_id": "ak:policy:0198ff00-0000-7000-8000-000000000001",
            "recovery_policy_revision": 3,
            "recovery_session_id": "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c",
            "previous_device_generation": 7,
            "new_device_generation": 8,
            "replacement_authorize_payload_digest": format!("sha256:{}", "a".repeat(64))
        }))
        .unwrap();
        let principal = DidCoreId::new("ak:did_core:webvh:z6mkholder").unwrap();
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let realm_id =
            RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();

        let event = TypedEventDraft::<event_spec::DeviceReanchor>::new(
            ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            ActorId::account(AccountId::new(principal, station)),
            payload.clone(),
        )
        .unwrap()
        .author_with_digest_suite("2026-09-19T00:00:00Z".parse().unwrap(), DigestSuite::Sha256)
        .unwrap();

        assert_eq!(event.event().kind, event_spec::DeviceReanchor::KIND);
        assert_eq!(event.event().require_realm_id().unwrap(), realm_id);
        assert_eq!(
            event
                .event()
                .typed_payload::<event_spec::DeviceReanchor>()
                .unwrap(),
            payload
        );
    }

}
