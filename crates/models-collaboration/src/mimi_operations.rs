//! MIMI interoperability moderation and consent facade.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, ActorId, AuditReasonText, ConsentId, DidCoreId, EventAdmissionSubmission, EventId,
    EventKind, Hash, MimiRoomUri, MlsGroupId, NonEmptyString, PayloadProof, ProfileId,
    ProofContextId, Result, SchemaId, ServiceOperationId, StrandId, UnsignedPayloadProof,
    WireError, canonical, event_kind_str,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::objects::mimi::{
    MimiCiphertext, MimiConsentPurpose, MimiDelivery, MimiDeliveryStatus, MimiFailure,
    MimiIdentifier, MimiIdentifierMatch, MimiNotification, MimiNotificationRouting,
    MimiOhttpContext, MimiOpaquePayload, MimiRoomUpdate,
};

impl MimiRoomUpdateRequestBody {
    pub fn validate(&self) -> Result<()> {
        if (self.update.kind.as_str() == event_kind_str::MIMI_ROOM_BINDING)
            != self.room_binding_event.is_some()
        {
            return Err(WireError::Protocol(
                "MIMI room_binding update requires its exact caller-authored Event, and other updates must omit it"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiRoomUpdateResponseBody {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub room_state_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub rejections: Option<Vec<MimiFailure>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiNotifyResponseBody {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = u64)))]
    pub retry_after_ms: Option<NonZeroU64>,
}

/// Ask a named Arkret holder to grant consent to a named Arkret Actor.
///
/// The signed request writes both identities in full and the facade freezes
/// exactly those into its private correlation, so `update_consent` is a byte
/// comparison rather than a re-resolution against whatever the facade's
/// current Station or alias table happens to say.
// Field declaration order is byte-for-byte the properties order of
// mimi-operations.schema.json#/$defs/mimi_request_consent_request_body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MimiRequestConsentRequestBody {
    /// Exact Actor the requester is asking as, Station and actor role
    /// included. `consent-model.md` section 6.1 compares an ordinary peer by
    /// complete `ActorId` and forbids falling back to a bare principal, so a
    /// correlation frozen on a principal core could never be reconciled
    /// without one side reducing dimensions.
    pub requester_actor_id: ActorId,
    /// Exact Account the request is addressed to, chosen and signed by the
    /// requester. It is not evidence that the holder exists, is visible or has
    /// consented: a syntactically valid authenticated request returns an
    /// indistinguishable opaque outcome either way.
    pub holder_account_id: AccountId,
    pub purpose: MimiConsentPurpose,
    /// Optional interop context. It grants no Realm authority and neither
    /// widens nor narrows the consent scope; when present it is covered by the
    /// unsigned-body digest like every other member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub strand_id: Option<StrandId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<DateTime<Utc>>,
    /// Required requester operation proof over
    /// `ak.mimi_request_consent_request_proof.v1`. Missing authorized current
    /// evidence fails closed before correlation creation or holder lookup.
    pub proofs: Vec<PayloadProof>,
}

impl MimiRequestConsentRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.holder_account_id.validate()?;
        if self.proofs.is_empty() {
            return Err(WireError::Protocol(
                "MIMI request_consent requires at least one requester proof".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn unsigned_payload(&self) -> Result<Value> {
        mimi_unsigned_body_without_proofs(self)
    }

    pub fn payload_digest(&self) -> Result<Hash> {
        mimi_payload_digest(&self.unsigned_payload()?)
    }

    pub fn proof_binding_bytes(&self, proof: &PayloadProof) -> Result<Vec<u8>> {
        proof.validate_production()?;
        self.unsigned_proof_binding_bytes(&proof.unsigned())
    }

    /// Construct the signing preimage before a signature exists.
    pub fn unsigned_proof_binding_bytes(&self, proof: &UnsignedPayloadProof) -> Result<Vec<u8>> {
        mimi_proof_binding_bytes(
            ProofContextId::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1,
            ServiceOperationId::OPEN_MIMI_COMMAND_REQUEST_CONSENT_V1,
            Some(serde_json::to_value(&self.requester_actor_id)?),
            vec![
                (
                    "holder_account_id",
                    serde_json::to_value(&self.holder_account_id)?,
                ),
                ("purpose", serde_json::to_value(self.purpose)?),
            ],
            &self.payload_digest()?,
            proof,
        )
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MimiConsentDecision {
    Accept,
    Deny,
    Revoke,
}

impl MimiConsentDecision {
    #[must_use]
    pub const fn required_consent_event_kind(self) -> EventKind {
        EventKind::ConsentReplace
    }
}

/// Carries the caller-authored, caller-signed Arkret consent Event.
///
/// The facade verifies the detached MIMI operation signature over the complete
/// unsigned body using the exact holder Account's current accepted PCR device
/// generation and revocation state, not DID Document controller keys, then
/// submits `consent_event` unchanged through authority Event submission.
// Field declaration order is byte-for-byte the properties order of
// mimi-operations.schema.json#/$defs/mimi_update_consent_request_body.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MimiUpdateConsentRequestBody {
    pub consent_id: ConsentId,
    pub decision: MimiConsentDecision,
    pub actor_id: ActorId,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub consent_event: EventAdmissionSubmission,
    pub signature: PayloadProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<DateTime<Utc>>,
}

impl MimiUpdateConsentRequestBody {
    /// The carried Event must be the decision's own kind, authored by the same
    /// Actor the request is signed as. Correlation is private facade state.
    pub fn validate_consent_event(&self) -> Result<()> {
        let event = &self.consent_event.event;
        let expected_kind = self.decision.required_consent_event_kind();
        if event.kind != expected_kind || event.actor_id != self.actor_id {
            return Err(WireError::Protocol(
                "MIMI consent decision, event kind, and actor binding mismatch".to_owned(),
            ));
        }
        self.consent_event.validate()?;
        let payload: crate::events_payloads::consent::ConsentReplacePayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        payload.validate()?;
        Ok(())
    }

    /// Check the signed replacement against the authenticated exact pre-state.
    /// The authority must repeat the same expected-current CAS in its acceptance transaction.
    pub fn validate_replacement_for(
        &self,
        peer: &ActorId,
        scope: arkret_wire::ConsentScope,
        current: Option<&crate::call_invitation::CurrentConsent>,
    ) -> Result<()> {
        use crate::events_payloads::consent::{
            ConsentExpectedCurrent, ConsentPeer, ConsentReplacePayload,
        };
        self.validate_consent_event()?;
        let payload: ConsentReplacePayload =
            serde_json::from_value(serde_json::to_value(&self.consent_event.event.payload)?)?;
        let ConsentPeer::Actor { actor_id } = &payload.peer;
        if actor_id != peer || current.is_some_and(|row| &row.selector.peer_id != peer) {
            return Err(WireError::Protocol(
                "MIMI replacement names a different exact peer".into(),
            ));
        }
        let expected = current.map_or(ConsentExpectedCurrent::NeverWritten, |row| {
            ConsentExpectedCurrent::Present {
                commit_id: row.revision.commit_id.clone(),
            }
        });
        if payload.expected_current != expected {
            return Err(WireError::Protocol(
                "MIMI replacement does not sign the exact current revision".into(),
            ));
        }
        if let Some(row) = current {
            row.value.validate()?;
        }
        let previous = current.map_or(&[][..], |row| row.value.permissions.as_slice());
        let previous_others: Vec<_> = previous
            .iter()
            .filter(|p| p.consent_scope != scope)
            .collect();
        let next_others: Vec<_> = payload
            .permissions
            .iter()
            .filter(|p| p.consent_scope != scope)
            .collect();
        let target = payload
            .permissions
            .iter()
            .find(|p| p.consent_scope == scope);
        let existed = previous
            .iter()
            .any(|permission| permission.consent_scope == scope);
        let valid_target = match self.decision {
            MimiConsentDecision::Accept => target.is_some(),
            MimiConsentDecision::Deny | MimiConsentDecision::Revoke => existed && target.is_none(),
        };
        if previous_others != next_others || !valid_target {
            return Err(WireError::Protocol(
                "MIMI replacement has no valid correlated change or alters unrelated permissions"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Canonical request value covered by the operation proof. The detached
    /// proof is omitted to avoid a self-referential digest.
    pub fn unsigned_payload(&self) -> Result<Value> {
        mimi_unsigned_body_without_signature(self)
    }

    /// Digest of the complete request with only the detached proof omitted.
    pub fn payload_digest(&self) -> Result<Hash> {
        mimi_payload_digest(&self.unsigned_payload()?)
    }

    /// Canonical `ak.mimi_update_consent_request_proof.v1` transcript shared by
    /// MIMI consent proof producers and verifiers.
    pub fn signature_binding_bytes(&self) -> Result<Vec<u8>> {
        self.signature.validate_production()?;
        self.unsigned_signature_binding_bytes(&self.signature.unsigned())
    }

    /// Bind unsigned proof metadata before finalizing the request signature.
    pub fn unsigned_signature_binding_bytes(
        &self,
        proof: &UnsignedPayloadProof,
    ) -> Result<Vec<u8>> {
        mimi_proof_binding_bytes(
            ProofContextId::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1,
            ServiceOperationId::OPEN_MIMI_COMMAND_UPDATE_CONSENT_V1,
            Some(serde_json::to_value(&self.actor_id)?),
            vec![
                ("consent_id", serde_json::to_value(&self.consent_id)?),
                ("decision", serde_json::to_value(self.decision)?),
            ],
            &self.payload_digest()?,
            proof,
        )
    }
}

/// Canonical unsigned MIMI body for the array-carrier families: the top-level
/// `proofs` member is removed outright — never set to `null` — and every
/// optional field that is actually present is retained
/// (`extensions/mimi-interop.md` section 5.1).
fn mimi_unsigned_body_without_proofs<T: Serialize>(body: &T) -> Result<Value> {
    Ok(canonical::unsigned_value(body, &["proofs"])?)
}

/// Same rule for the families whose detached proof is carried by a single
/// top-level `signature` member.
fn mimi_unsigned_body_without_signature<T: Serialize>(body: &T) -> Result<Value> {
    Ok(canonical::unsigned_value(body, &["signature"])?)
}

fn mimi_payload_digest(unsigned_body: &Value) -> Result<Hash> {
    Hash::new(canonical::canonical_sha256(unsigned_body)?).map_err(Into::into)
}

/// Canonical MIMI actor-proof transcript
/// (`extensions/mimi-interop.md` section 5.1).
///
/// `context` is the object family's own registered context, so a signature
/// valid under one family can never be replayed into another and a
/// request/outcome direction swap is blocked by the context alone. `targets`
/// carries the family's verbatim target identifiers in
/// `proof-context-registry.json` `binding_fields` order; `issuer` is present
/// iff the family's wire shape defines an originator field.
fn mimi_proof_binding_bytes(
    context: &str,
    operation_id: &str,
    issuer: Option<Value>,
    targets: Vec<(&'static str, Value)>,
    payload_digest: &Hash,
    proof: &UnsignedPayloadProof,
) -> Result<Vec<u8>> {
    arkret_wire::service_operation_proof_binding_bytes(
        context,
        operation_id,
        issuer,
        targets,
        payload_digest,
        proof,
    )
}

#[cfg(test)]
mod tests {
    use arkret_wire::{
        Audience, DidCoreId, DidUrl, EventId, RealmId, ScopeRef, proof_kind, test_support,
    };
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    fn alice() -> DidCoreId {
        DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap()
    }

    fn bob() -> DidCoreId {
        DidCoreId::new("ak:did_core:webvh:z6mkfixture:bob.example").unwrap()
    }

    fn station() -> DidCoreId {
        DidCoreId::new("ak:did_core:web:station.example").unwrap()
    }

    fn consent_id() -> ConsentId {
        ConsentId::new("ak:consent:0198ff00-0000-7000-8000-000000000001").unwrap()
    }

    fn holder_actor_id() -> ActorId {
        ActorId::account(AccountId::new(bob(), station()))
    }

    fn fixture_proof() -> PayloadProof {
        PayloadProof {
            kind: proof_kind::DETACHED_JWS.to_owned(),
            verification_method: DidUrl::new("did:web:alice.example#device-1").unwrap(),
            payload_digest: Hash::new(format!("sha256:{}", "ab".repeat(32))).unwrap(),
            created_at: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            domain: Some("ak:trust_domain:station.example".to_owned()),
            audience: Some(Audience::Single(
                "ak:did_core:web:station.example".to_owned(),
            )),
            proof_purpose: None,
            jws: "eyJhbGciOiJFZERTQSJ9..c2ln".to_owned(),
        }
    }

    fn consent_event(kind: EventKind, payload: Value) -> EventAdmissionSubmission {
        let realm_id = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x21; 32],
        ));
        let at = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let event = test_support::raw_event_for_actor_at(
            kind.as_str(),
            ScopeRef::Realm { realm_id },
            holder_actor_id(),
            payload,
            at,
        )
        .unwrap();
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        let did = arkret_wire::Did::new("did:webvh:z6mkfixture:bob.example").unwrap();
        let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
            [37; 32],
            did.clone(),
            DidUrl::new(format!("{did}#device-1")).unwrap(),
        );
        arkret_signatures::sign_event(
            &mut authored,
            &signer,
            arkret_signatures::SignEventOptions::new().with_created_at(at),
        )
        .unwrap();
        EventAdmissionSubmission::new(authored.into_event())
    }

    fn request_consent_value() -> Value {
        json!({
            "requester_actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": alice(),
                    "station_id": station()
                }
            },
            "holder_account_id": {
                "principal_id": bob(),
                "station_id": station()
            },
            "purpose": "voice_call",
            "expires_at": "2026-09-08T00:00:00.000Z",
            "proofs": [fixture_proof()]
        })
    }

    fn update_consent_value(decision: &str, kind: EventKind) -> Value {
        json!({
            "consent_id": consent_id(),
            "decision": decision,
            "actor_id": holder_actor_id(),
            "consent_event": consent_event(kind, json!({"peer":{"kind":"actor","actor_id":holder_actor_id()},"expected_current":{"state":"never_written"},"permissions":[{"consent_scope":"voice_call"}]})),
            "signature": fixture_proof()
        })
    }

    #[test]
    fn request_consent_body_round_trips_and_is_closed() {
        let value = request_consent_value();
        let parsed: MimiRequestConsentRequestBody =
            serde_json::from_value(value.clone()).expect("closed request body");
        parsed.validate().expect("one requester proof is present");
        assert_eq!(parsed.purpose, MimiConsentPurpose::VoiceCall);
        assert!(parsed.strand_id.is_none());
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        let mut unknown = value.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("policy_revision".to_owned(), json!(7));
        assert!(serde_json::from_value::<MimiRequestConsentRequestBody>(unknown).is_err());

        for required in [
            "requester_actor_id",
            "holder_account_id",
            "purpose",
            "proofs",
        ] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(required);
            assert!(
                serde_json::from_value::<MimiRequestConsentRequestBody>(missing).is_err(),
                "{required} must not become optional"
            );
        }
    }

    #[test]
    fn request_consent_transcript_binds_the_holder_and_purpose() {
        let body: MimiRequestConsentRequestBody =
            serde_json::from_value(request_consent_value()).unwrap();
        let mut unsigned = body;
        unsigned.proofs = Vec::new();
        let mut proof = fixture_proof();
        proof.payload_digest = unsigned.payload_digest().unwrap();

        let bytes = unsigned
            .unsigned_proof_binding_bytes(&proof.unsigned())
            .expect("canonical transcript");
        let transcript: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            transcript["context"],
            json!(ProofContextId::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1)
        );
        assert_eq!(
            transcript["operation_id"],
            json!(ServiceOperationId::OPEN_MIMI_COMMAND_REQUEST_CONSENT_V1)
        );
        assert_eq!(transcript["purpose"], json!("voice_call"));
        assert_eq!(
            transcript["issuer"],
            serde_json::to_value(&unsigned.requester_actor_id).unwrap()
        );

        // The unsigned digest covers `holder_account_id`, so a swapped holder
        // cannot reuse a proof frozen on the original correlation.
        let mut swapped = unsigned;
        swapped.holder_account_id.principal_id =
            DidCoreId::new("ak:did_core:webvh:z6mkfixture:mallory.example").unwrap();
        assert!(
            swapped
                .unsigned_proof_binding_bytes(&proof.unsigned())
                .is_err()
        );
    }

    #[test]
    fn update_consent_body_round_trips_and_is_closed() {
        let value = update_consent_value("accept", EventKind::ConsentReplace);
        let parsed: MimiUpdateConsentRequestBody =
            serde_json::from_value(value.clone()).expect("closed request body");
        parsed
            .validate_consent_event()
            .expect("the original signed replacement matches decision=accept");
        assert_eq!(parsed.decision, MimiConsentDecision::Accept);
        assert!(parsed.reason.is_none());
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        let mut unknown = value.clone();
        unknown
            .as_object_mut()
            .unwrap()
            .insert("policy_revision".to_owned(), json!(7));
        assert!(serde_json::from_value::<MimiUpdateConsentRequestBody>(unknown).is_err());

        for required in [
            "consent_id",
            "decision",
            "actor_id",
            "consent_event",
            "signature",
        ] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(required);
            assert!(
                serde_json::from_value::<MimiUpdateConsentRequestBody>(missing).is_err(),
                "{required} must not become optional"
            );
        }
    }

    #[test]
    fn all_decisions_carry_a_complete_replacement_without_native_correlation() {
        for decision in ["accept", "deny", "revoke"] {
            let mut body: MimiUpdateConsentRequestBody =
                serde_json::from_value(update_consent_value(decision, EventKind::ConsentReplace))
                    .unwrap();
            body.validate_consent_event().unwrap();
            body.consent_id =
                ConsentId::new("ak:consent:0198ff00-0000-7000-8000-000000000002").unwrap();
            body.validate_consent_event().unwrap();
            body.consent_event.event.kind = EventKind::MessageCreate;
            assert!(body.validate_consent_event().is_err());
        }
    }

    #[test]
    fn mimi_removal_cannot_synthesize_a_decision_from_never_written() {
        use arkret_wire::ConsentScope;

        let peer = holder_actor_id();
        for decision in [MimiConsentDecision::Deny, MimiConsentDecision::Revoke] {
            let mut request: MimiUpdateConsentRequestBody =
                serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace))
                    .unwrap();
            request.decision = decision;
            request.consent_event = consent_event(
                EventKind::ConsentReplace,
                json!({
                    "peer":{"kind":"actor","actor_id":peer},
                    "expected_current":{"state":"never_written"},
                    "permissions":[]
                }),
            );
            request.validate_consent_event().unwrap();
            assert!(
                request
                    .validate_replacement_for(&peer, ConsentScope::VoiceCall, None)
                    .is_err(),
                "deny/revoke requires an existing correlated permission",
            );
        }
    }

    #[test]
    fn mimi_removal_cannot_synthesize_a_decision_when_another_scope_exists() {
        use arkret_wire::{CommitStreamRef, ConsentScope, CurrentRevision, RealmCommitId};

        use crate::call_invitation::{
            ConsentCurrentSelector, ConsentCurrentSelectorKind, CurrentConsent,
        };
        use crate::consent_operations::ConsentValue;

        let peer = holder_actor_id();
        let revision = CurrentRevision {
            commit_id: RealmCommitId::from_digest([19; 32]),
            stream_position: 9,
        };
        let permissions = json!([{"consent_scope":"presence","constraints":[],"reason":""}]);
        for decision in [MimiConsentDecision::Deny, MimiConsentDecision::Revoke] {
            let mut request: MimiUpdateConsentRequestBody =
                serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace))
                    .unwrap();
            request.decision = decision;
            request.consent_event = consent_event(
                EventKind::ConsentReplace,
                json!({
                    "peer":{"kind":"actor","actor_id":peer},
                    "expected_current":{"state":"present","commit_id":revision.commit_id},
                    "permissions":permissions
                }),
            );
            let current = CurrentConsent {
                selector: ConsentCurrentSelector {
                    kind: ConsentCurrentSelectorKind::Consent,
                    peer_id: peer.clone(),
                },
                source_stream_ref: CommitStreamRef::Realm {
                    realm_id: request.consent_event.event.realm_id.clone(),
                },
                revision: revision.clone(),
                value: ConsentValue {
                    permissions: serde_json::from_value(permissions.clone()).unwrap(),
                },
            };
            request.validate_consent_event().unwrap();
            assert!(
                request
                    .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
                    .is_err(),
                "an unrelated stored scope cannot supply the correlated precondition",
            );
        }
    }

    #[test]
    fn mimi_replacement_binds_exact_current_and_preserves_unrelated_optional_members() {
        use arkret_wire::{CommitStreamRef, ConsentScope, CurrentRevision, RealmCommitId};

        use crate::call_invitation::{
            ConsentCurrentSelector, ConsentCurrentSelectorKind, CurrentConsent,
        };
        use crate::consent_operations::ConsentValue;
        let mut request: MimiUpdateConsentRequestBody =
            serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace))
                .unwrap();
        let peer = holder_actor_id();
        let revision = CurrentRevision {
            commit_id: RealmCommitId::from_digest([17; 32]),
            stream_position: 7,
        };
        let current=CurrentConsent{selector:ConsentCurrentSelector{kind:ConsentCurrentSelectorKind::Consent,peer_id:peer.clone()},source_stream_ref:CommitStreamRef::Realm{realm_id:request.consent_event.event.realm_id.clone()},revision:revision.clone(),value:ConsentValue{permissions:serde_json::from_value(json!([{"consent_scope":"voice_call","expires_at":"2020-01-01T00:00:00.000Z"},{"consent_scope":"presence","constraints":[],"reason":""}])).unwrap()}};
        let replacement = |permissions: Value| json!({"peer":{"kind":"actor","actor_id":peer},"expected_current":{"state":"present","commit_id":revision.commit_id},"permissions":permissions});
        request.consent_event = consent_event(
            EventKind::ConsentReplace,
            replacement(
                json!([{"consent_scope":"voice_call"},{"consent_scope":"presence","constraints":[],"reason":""}]),
            ),
        );
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
            .unwrap();
        request.decision = MimiConsentDecision::Revoke;
        request.consent_event = consent_event(
            EventKind::ConsentReplace,
            replacement(json!([{"consent_scope":"presence","constraints":[],"reason":""}])),
        );
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
            .unwrap();
        request.decision = MimiConsentDecision::Deny;
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
            .unwrap();
        request.decision = MimiConsentDecision::Revoke;
        request.consent_event = consent_event(
            EventKind::ConsentReplace,
            replacement(json!([{"consent_scope":"presence","reason":""}])),
        );
        assert!(
            request
                .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&current))
                .is_err()
        );
        request.consent_event = consent_event(
            EventKind::ConsentReplace,
            replacement(json!([{"consent_scope":"presence","constraints":[],"reason":""}])),
        );
        let mut later_read_coordinate = current;
        later_read_coordinate.revision.stream_position += 1;
        request
            .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&later_read_coordinate))
            .unwrap();
        assert_eq!(later_read_coordinate.revision.stream_position, 8);
        let mut stale = later_read_coordinate;
        stale.revision.commit_id = RealmCommitId::from_digest([18; 32]);
        assert!(
            request
                .validate_replacement_for(&peer, ConsentScope::VoiceCall, Some(&stale))
                .is_err()
        );
        assert!(
            request
                .validate_replacement_for(&peer, ConsentScope::VoiceCall, None)
                .is_err()
        );
    }

    #[test]
    fn update_consent_transcript_binds_the_correlation_and_decision() {
        let body: MimiUpdateConsentRequestBody =
            serde_json::from_value(update_consent_value("accept", EventKind::ConsentReplace))
                .unwrap();
        let mut proof = fixture_proof();
        proof.payload_digest = body.payload_digest().unwrap();

        let bytes = body
            .unsigned_signature_binding_bytes(&proof.unsigned())
            .expect("canonical transcript");
        let transcript: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            transcript["context"],
            json!(ProofContextId::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1)
        );
        assert_eq!(
            transcript["operation_id"],
            json!(ServiceOperationId::OPEN_MIMI_COMMAND_UPDATE_CONSENT_V1)
        );
        assert_eq!(transcript["consent_id"], json!(body.consent_id));
        assert_eq!(transcript["decision"], json!("accept"));

        // The carried proof's digest is part of the transcript contract: a
        // digest that no longer matches the unsigned body is refused rather
        // than silently re-derived.
        let mut stale = proof;
        stale.payload_digest = Hash::new(format!("sha256:{}", "cd".repeat(32))).unwrap();
        assert!(
            body.unsigned_signature_binding_bytes(&stale.unsigned())
                .is_err()
        );
    }
}

impl MimiSubmitMessageRequestBody {
    /// Verify all bindings which depend only on the signed original and the two Stations.
    pub fn validate_for_stations(&self, source: &DidCoreId, governor: &DidCoreId) -> Result<()> {
        use arkret_wire::MlsWelcomeRecipientEndpoint::{AgentRuntime, Device};
        self.event_submission.validate()?;
        let event = &self.event_submission.event;
        let invalid = |s: &str| WireError::Protocol(s.to_owned());
        if !matches!(
            event.kind,
            EventKind::MessageCreate
                | EventKind::MessageRevise
                | EventKind::MessageRedact
                | EventKind::ReactionAdd
                | EventKind::ReactionRemove
                | EventKind::RelationCreate
                | EventKind::RelationUpdate
                | EventKind::RelationTombstone
        ) || event.actual_signer() != &self.sender_actor_id
        {
            return Err(invalid("MIMI requires an allowed participant-signed Event"));
        }
        let proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| invalid("missing MIMI Event proof"))?;
        let remote = source != governor;
        if let Some(account) = self.sender_actor_id.as_account_id() {
            if &account.station_id != source {
                return Err(invalid("MIMI source differs from the producer Station"));
            }
        } else if remote
            || self.sender_actor_id.as_realm_actor_id().is_none()
            || !matches!(self.sender_endpoint, Device { .. })
        {
            return Err(invalid("MIMI Realm Device requires its local governor"));
        }
        let is_device = match &self.sender_endpoint {
            Device { device_id }
                if proof
                    .verification_method
                    .as_str()
                    .split_once('#')
                    .map(|(_, f)| f)
                    == Some(device_id.as_str()) =>
            {
                true
            }
            AgentRuntime {
                verification_method,
            } if verification_method == &proof.verification_method => false,
            _ => return Err(invalid("MIMI endpoint differs from the signed Event")),
        };
        if self.producer_device_evidence.is_some() != (remote && is_device)
            || self.producer_agent_evidence.is_some() != (remote && !is_device)
        {
            return Err(invalid(
                "MIMI producer evidence differs from its route or endpoint",
            ));
        }
        let slot = event
            .payload
            .get("encrypted_content")
            .or_else(|| event.payload.get("encrypted_payload"));
        if self.content_backup_source.is_some() != (remote && slot.is_some())
            || self.ciphertext.is_some() != slot.is_some()
            || self.epoch.is_some() != slot.is_some()
            || (event.payload.contains_key("encrypted_metadata") && slot.is_none())
        {
            return Err(invalid(
                "MIMI encrypted slot carriers differ from the original",
            ));
        }
        if let (Some(slot), Some(ciphertext)) = (slot, self.ciphertext.as_ref()) {
            let bytes = arkret_canonical::canonical_json_bytes(slot)?;
            let envelope: arkret_models_crypto::EncryptedEnvelope =
                serde_json::from_value(slot.clone())?;
            if self.mls_group_id.as_ref() != Some(&event.scope_ref.canonical_mls_group_id()?)
                || self.epoch != Some(envelope.encryption_context.epoch())
                || ciphertext.payload.as_str() != arkret_canonical::base64url_encode(&bytes)
                || ciphertext.ciphertext_digest.as_str() != arkret_canonical::sha256_digest(&bytes)
            {
                return Err(invalid(
                    "MIMI ciphertext or epoch differs from the original encrypted slot",
                ));
            }
        }
        Ok(())
    }
}

/// The original signed `mimi-interop.schema.json#/$defs/content_mapping_receipt`
/// carried by a successful inbound submit. Extension members remain signed.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiContentMappingReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub schema: Option<SchemaId>,
    pub receipt_kind: String,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub profile: ProfileId,
    pub mimi_room_uri: MimiRoomUri,
    pub source_format: String,
    pub target_format: String,
    pub original_envelope_digest: Hash,
    pub mapped_operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub mimi_message_id: Option<String>,
    pub arkret_event_id: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub accepted_at: Option<DateTime<Utc>>,
    pub proof: PayloadProof,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

impl MimiContentMappingReceipt {
    pub fn signature_bytes(&self) -> Result<Vec<u8>> {
        mimi_content_mapping_receipt_signature_bytes(&serde_json::to_value(self)?)
    }
}

pub fn mimi_content_mapping_receipt_signature_bytes(receipt: &Value) -> Result<Vec<u8>> {
    let mut receipt = receipt.clone();
    receipt
        .as_object_mut()
        .ok_or_else(|| {
            WireError::Protocol("MIMI content mapping receipt must be an object".into())
        })?
        .remove("proof");
    Ok(canonical::canonical_json_bytes(&serde_json::json!({
        "context": ProofContextId::MIMI_CONTENT_MAPPING_RECEIPT_PROOF_V1,
        "receipt": receipt,
    }))?)
}

/// Hash the exact decoded request as received or prepared by the origin Station.
pub fn mimi_forward_body_digest(original_request: &Value) -> Result<Hash> {
    let mut projected = original_request.clone();
    projected
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("MIMI request must be an object".into()))?
        .remove("producer_device_evidence");
    Hash::new(canonical::canonical_sha256(&projected)?).map_err(Into::into)
}

impl MimiSubmitMessageResponseBody {
    /// `accepted` and `rejected` are total statements about the same fan-out,
    /// so neither can be reported together with evidence of the other.
    pub fn validate(&self) -> Result<()> {
        let accepted = self.delivery.status != MimiDeliveryStatus::Rejected;
        if accepted != self.content_mapping_receipt.is_some() {
            return Err(WireError::Protocol(
                "MIMI delivery status requires the corresponding receipt presence".into(),
            ));
        }
        if let Some(receipt) = &self.content_mapping_receipt
            && (receipt.receipt_kind != "content_mapping_receipt"
                || receipt.profile.as_str() != ProfileId::MIMI_INTEROP_V1
                || receipt
                    .schema
                    .as_ref()
                    .is_some_and(|schema| schema.as_str() != SchemaId::MIMI_INTEROP_V1)
                || self
                    .event_ref
                    .as_ref()
                    .is_some_and(|id| id != &receipt.arkret_event_id))
        {
            return Err(WireError::Protocol(
                "invalid MIMI content mapping receipt".into(),
            ));
        }
        match self.delivery.status {
            MimiDeliveryStatus::Accepted if !self.rejections.is_empty() => Err(
                WireError::Protocol("accepted MIMI delivery carries no rejections".to_owned()),
            ),
            MimiDeliveryStatus::Rejected if !self.delivery.delivered_to_ids.is_empty() => {
                Err(WireError::Protocol(
                    "rejected MIMI delivery carries no delivered_to_ids".to_owned(),
                ))
            }
            _ => Ok(()),
        }
    }
}

/// Closed request for `ak.open.mimi.read.identifiers.v1`.
/// `mimi-operations.schema.json#/$defs/mimi_identifier_query_request_body`.
// Field order matches the schema properties and therefore the canonical body.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiIdentifierQueryRequestBody {
    #[serde(deserialize_with = "deserialize_identifier_query_identifiers")]
    pub identifiers: Vec<MimiIdentifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub requester_id: Option<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub privacy_profile: Option<NonEmptyString>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_nonempty_identifier_query_proofs"
    )]
    pub proofs: Vec<PayloadProof>,
}

fn deserialize_identifier_query_identifiers<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<MimiIdentifier>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let identifiers = Vec::<MimiIdentifier>::deserialize(deserializer)?;
    if !(1..=1000).contains(&identifiers.len()) {
        return Err(serde::de::Error::custom(
            "MIMI identifier query requires 1..=1000 identifiers",
        ));
    }
    Ok(identifiers)
}

fn deserialize_nonempty_identifier_query_proofs<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<PayloadProof>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let proofs = Vec::<PayloadProof>::deserialize(deserializer)?;
    if proofs.is_empty() {
        return Err(serde::de::Error::custom(
            "present MIMI identifier query proofs must be non-empty",
        ));
    }
    Ok(proofs)
}

impl MimiIdentifierQueryRequestBody {
    pub fn validate(&self) -> Result<()> {
        if !(1..=1000).contains(&self.identifiers.len()) {
            return Err(WireError::Protocol(
                "MIMI identifier query requires 1..=1000 identifiers".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn unsigned_payload(&self) -> Result<Value> {
        self.validate()?;
        mimi_unsigned_body_without_proofs(self)
    }

    pub fn payload_digest(&self) -> Result<Hash> {
        mimi_payload_digest(&self.unsigned_payload()?)
    }

    pub fn proof_binding_bytes(&self, proof: &PayloadProof) -> Result<Vec<u8>> {
        proof.validate_production()?;
        self.unsigned_proof_binding_bytes(&proof.unsigned())
    }

    pub fn unsigned_proof_binding_bytes(&self, proof: &UnsignedPayloadProof) -> Result<Vec<u8>> {
        mimi_proof_binding_bytes(
            ProofContextId::MIMI_IDENTIFIER_QUERY_REQUEST_PROOF_V1,
            ServiceOperationId::OPEN_MIMI_READ_IDENTIFIERS_V1,
            self.requester_id.as_ref().map(|id| serde_json::json!(id)),
            Vec::new(),
            &self.payload_digest()?,
            proof,
        )
    }
}

// Counterpart for
// `mimi-operations.schema.json#/$defs/mimi_identifier_query_response_body`.
//
// The outcome is a proof-carrying object: its registered proof context is
// `ak.mimi_identifier_query_outcome_proof.v1`, and the signed transcript is
// the canonical body with `proofs` removed.
// Field declaration order is byte-for-byte the properties order of
// mimi-operations.schema.json#/$defs/mimi_identifier_query_response_body.

impl MimiIdentifierQueryResponseBody {
    pub fn unsigned_payload(&self) -> Result<Value> {
        mimi_unsigned_body_without_proofs(self)
    }

    pub fn payload_digest(&self) -> Result<Hash> {
        mimi_payload_digest(&self.unsigned_payload()?)
    }

    pub fn proof_binding_bytes(&self, proof: &PayloadProof) -> Result<Vec<u8>> {
        proof.validate_production()?;
        self.unsigned_proof_binding_bytes(&proof.unsigned())
    }

    /// Construct the signing preimage before a signature exists.
    pub fn unsigned_proof_binding_bytes(&self, proof: &UnsignedPayloadProof) -> Result<Vec<u8>> {
        mimi_proof_binding_bytes(
            ProofContextId::MIMI_IDENTIFIER_QUERY_OUTCOME_PROOF_V1,
            ServiceOperationId::OPEN_MIMI_READ_IDENTIFIERS_V1,
            None,
            Vec::new(),
            &self.payload_digest()?,
            proof,
        )
    }
}

/// Closed request for `ak.open.mimi.command.proxy_download.v1`.
/// `mimi-operations.schema.json#/$defs/mimi_proxy_download_request_body`.
// The schema's `asset_ref` anyOf accepts a typed BlobRef or an ordinary
// non-empty opaque provider reference; NonEmptyString preserves both branches.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiProxyDownloadRequestBody {
    pub asset_ref: NonEmptyString,
    pub requester_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub strand_id: Option<StrandId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub ohttp_context: Option<MimiOhttpContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub range: Option<NonEmptyString>,
}

// Counterpart for
// `mimi-operations.schema.json#/$defs/mimi_proxy_download_response_body`.
//
// Operation `ak.open.mimi.command.proxy_download.v1`. `download_ref` is the
// provider's own opaque handle; the SDK never interprets it as a URL or as a
// typed Arkret identifier.
// Field declaration order is byte-for-byte the properties order of
// mimi-operations.schema.json#/$defs/mimi_proxy_download_response_body.

#[cfg(test)]
mod mimi_relay_tests {
    use arkret_wire::{AccountId, DidCoreId, DidUrl, proof_kind};
    use chrono::TimeZone;
    use serde_json::json;

    use super::*;

    const EVENT: &str = "ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DEVICE: &str = "ak:device:0198ff00-0000-7000-8000-000000000001";
    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn identifier_query_request_value() -> Value {
        json!({
            "identifiers": [{"kind": "handle", "identifier_commitment": DIGEST}],
            "requester_id": "ak:did_core:web:provider.example",
            "privacy_profile": "private_identifier_query"
        })
    }

    #[test]
    fn identifier_query_request_is_closed_and_binds_its_request_context() {
        let value = identifier_query_request_value();
        let body: MimiIdentifierQueryRequestBody = serde_json::from_value(value.clone()).unwrap();
        body.validate().unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), value);
        let proof = PayloadProof {
            kind: proof_kind::DETACHED_JWS.to_owned(),
            verification_method: DidUrl::new("did:web:provider.example#key-1").unwrap(),
            payload_digest: body.payload_digest().unwrap(),
            created_at: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            domain: Some(ProofContextId::MIMI_IDENTIFIER_QUERY_REQUEST_PROOF_V1.to_owned()),
            audience: Some(arkret_wire::Audience::Single(
                "ak:did_core:web:station.example".to_owned(),
            )),
            proof_purpose: None,
            jws: "eyJhbGciOiJFZERTQSJ9..c2ln".to_owned(),
        };
        let transcript = String::from_utf8(body.proof_binding_bytes(&proof).unwrap()).unwrap();
        assert!(transcript.contains(ProofContextId::MIMI_IDENTIFIER_QUERY_REQUEST_PROOF_V1));
        assert!(transcript.contains(ServiceOperationId::OPEN_MIMI_READ_IDENTIFIERS_V1));
        assert!(transcript.contains("ak:did_core:web:provider.example"));

        let mut anonymous = body;
        anonymous.requester_id = None;
        anonymous.proofs.push(proof.clone());
        let digest_with_proof = anonymous.payload_digest().unwrap();
        anonymous.proofs.clear();
        assert_eq!(anonymous.payload_digest().unwrap(), digest_with_proof);
        let mut anonymous_proof = proof;
        anonymous_proof.payload_digest = digest_with_proof;
        let unsigned_transcript = String::from_utf8(
            anonymous
                .unsigned_proof_binding_bytes(&anonymous_proof.unsigned())
                .unwrap(),
        )
        .unwrap();
        assert!(!unsigned_transcript.contains("\"issuer\""));

        let mut unknown = value.clone();
        unknown["unregistered"] = json!(true);
        assert!(serde_json::from_value::<MimiIdentifierQueryRequestBody>(unknown).is_err());
        let mut empty = value;
        empty["identifiers"] = json!([]);
        assert!(serde_json::from_value::<MimiIdentifierQueryRequestBody>(empty).is_err());
        let mut empty_proofs = identifier_query_request_value();
        empty_proofs["proofs"] = json!([]);
        assert!(serde_json::from_value::<MimiIdentifierQueryRequestBody>(empty_proofs).is_err());
    }

    #[test]
    fn proxy_download_request_preserves_opaque_and_typed_asset_refs() {
        for asset_ref in [
            "provider-download-1",
            "ak:blob:sha256:01015dc8af66d01f557ea63f13538f1964848840a350c5311d1efc8ad138bb91",
        ] {
            let value = json!({
                "asset_ref": asset_ref,
                "requester_id": "ak:did_core:web:provider.example",
                "ohttp_context": {"context_id": "relay-1", "request_digest": DIGEST}
            });
            let body: MimiProxyDownloadRequestBody = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(&body).unwrap(), value);
        }
        let invalid = json!({
            "asset_ref": "",
            "requester_id": "ak:did_core:web:provider.example"
        });
        assert!(serde_json::from_value::<MimiProxyDownloadRequestBody>(invalid).is_err());
    }

    fn sender() -> Value {
        json!({
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:webvh:z6mksender",
                "station_id": "ak:did_core:web:station.example"
            }
        })
    }

    fn submit_body_value() -> Value {
        json!({
            "sender_actor_id": sender(),
            "sender_endpoint": {"kind":"device","device_id":DEVICE},
            "event_submission": {"event":{
                "event_id": EVENT, "kind":"ak.message.create","realm_id":"ak:realm:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "scope_ref":{"kind":"realm","realm_id":"ak:realm:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                "actor_id":sender(),"created_at":"2026-09-16T00:00:00.000Z","payload":{}
            }},
            "ciphertext": {
                "content_type": "application/mls",
                "ciphertext_digest": DIGEST,
                "payload": "Y2lwaGVydGV4dA"
            },
            "mls_group_id": "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4",
            "epoch": "7",
            "associated_data": {
                "content_type": "application/octet-stream",
                "payload_digest": DIGEST
            }
        })
    }

    fn submit_outcome_value() -> Value {
        json!({
            "event_ref": EVENT,
            "delivery": {
                "status": "partial",
                "delivered_to_ids": ["ak:did_core:web:provider.example"]
            },
            "rejections": [{
                "reason_code": "consent_missing",
                "target_ref": "ak:did_core:web:other.example",
                "retry_after_ms": 500
            }],
            "content_mapping_receipt": {
                "receipt_kind": "content_mapping_receipt",
                "profile": "ak.profile.mimi_interop.v1",
                "mimi_room_uri": "mimi://provider.example/rooms/example",
                "source_format": "application/mimi-content",
                "target_format": "ak.message.create",
                "original_envelope_digest": DIGEST,
                "mapped_operation_id": "example",
                "arkret_event_id": EVENT,
                "proof": {
                    "kind": "detached_jws",
                    "verification_method": "did:web:provider.example#notary-key",
                    "payload_digest": DIGEST,
                    "created_at": "2026-07-11T00:00:00.000Z",
                    "jws": "eyJhbGciOiJFZDI1NTE5In0..AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            }
        })
    }

    #[test]
    fn submit_request_round_trips_in_schema_property_order() {
        let body: MimiSubmitMessageRequestBody =
            serde_json::from_value(submit_body_value()).unwrap();
        assert_eq!(
            serde_json::to_value(&body.sender_endpoint).unwrap()["device_id"],
            DEVICE
        );
        assert_eq!(body.epoch, Some(7));
        assert_eq!(serde_json::to_value(&body).unwrap(), submit_body_value());
    }

    #[test]
    fn only_sender_endpoint_and_original_submission_are_required() {
        for member in ["sender_actor_id", "sender_endpoint", "event_submission"] {
            let mut missing = submit_body_value();
            missing.as_object_mut().unwrap().remove(member);
            assert!(
                serde_json::from_value::<MimiSubmitMessageRequestBody>(missing).is_err(),
                "{member} must be required"
            );
        }
        let mut minimal = submit_body_value();
        let object = minimal.as_object_mut().unwrap();
        for member in ["mls_group_id", "epoch", "ciphertext", "associated_data"] {
            object.remove(member);
        }
        let body: MimiSubmitMessageRequestBody = serde_json::from_value(minimal.clone()).unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), minimal);
    }

    /// The room's group id is the Arkret scope derivation, so a
    /// provider-chosen name has no spelling that parses at all -- there is
    /// nothing left for a runtime guard to catch.
    #[test]
    fn a_provider_chosen_group_name_does_not_parse() {
        for offered in ["mimi-group-1", "ak:realm:borrowed", ""] {
            let mut foreign = submit_body_value();
            foreign
                .as_object_mut()
                .unwrap()
                .insert("mls_group_id".to_owned(), json!(offered));
            assert!(
                serde_json::from_value::<MimiSubmitMessageRequestBody>(foreign).is_err(),
                "{offered} must not parse as an mls_group_id"
            );
        }
    }

    #[test]
    fn submit_request_rejects_unknown_members() {
        let mut extended = submit_body_value();
        extended
            .as_object_mut()
            .unwrap()
            .insert("plaintext".to_owned(), json!("hello"));
        assert!(serde_json::from_value::<MimiSubmitMessageRequestBody>(extended).is_err());
    }

    #[test]
    fn submit_outcome_round_trips_in_schema_property_order() {
        let outcome: MimiSubmitMessageResponseBody =
            serde_json::from_value(submit_outcome_value()).unwrap();
        assert_eq!(outcome.delivery.status, MimiDeliveryStatus::Partial);
        assert_eq!(outcome.rejections.len(), 1);
        outcome.validate().unwrap();
        assert_eq!(
            serde_json::to_value(&outcome).unwrap(),
            submit_outcome_value()
        );
    }

    #[test]
    fn accepted_delivery_requires_a_receipt_and_rejection_omits_it() {
        let mut missing = submit_outcome_value();
        missing.as_object_mut().unwrap().remove("delivery");
        assert!(serde_json::from_value::<MimiSubmitMessageResponseBody>(missing).is_err());

        for (status, valid) in [("accepted", false), ("partial", false), ("rejected", true)] {
            let outcome: MimiSubmitMessageResponseBody =
                serde_json::from_value(json!({"delivery": {"status": status}})).unwrap();
            assert_eq!(outcome.validate().is_ok(), valid);
        }
    }

    #[test]
    fn accepted_and_rejected_never_carry_the_other_branch_evidence() {
        let mut accepted = submit_outcome_value();
        accepted["delivery"]
            .as_object_mut()
            .unwrap()
            .insert("status".to_owned(), json!("accepted"));
        let outcome: MimiSubmitMessageResponseBody = serde_json::from_value(accepted).unwrap();
        assert!(outcome.validate().is_err());

        let mut rejected = submit_outcome_value();
        rejected["delivery"]
            .as_object_mut()
            .unwrap()
            .insert("status".to_owned(), json!("rejected"));
        let outcome: MimiSubmitMessageResponseBody = serde_json::from_value(rejected).unwrap();
        assert!(outcome.validate().is_err());
    }

    fn identifier_outcome_value() -> Value {
        json!({
            "matches": [{
                "identifier_commitment": DIGEST,
                "matched": true,
                "mimi_uri": "mimi://provider.example",
                "subject_id": "ak:did_core:web:provider.example"
            }],
            "has_more": false
        })
    }

    #[test]
    fn identifier_outcome_round_trips_and_binds_its_own_proof_context() {
        let outcome: MimiIdentifierQueryResponseBody =
            serde_json::from_value(identifier_outcome_value()).unwrap();
        assert_eq!(outcome.matches.len(), 1);
        assert!(!outcome.has_more);
        assert_eq!(
            serde_json::to_value(&outcome).unwrap(),
            identifier_outcome_value()
        );

        let proof = PayloadProof {
            kind: proof_kind::DETACHED_JWS.to_owned(),
            verification_method: DidUrl::new("did:web:provider.example#key-1").unwrap(),
            payload_digest: outcome.payload_digest().unwrap(),
            created_at: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            domain: Some(ProofContextId::MIMI_IDENTIFIER_QUERY_OUTCOME_PROOF_V1.to_owned()),
            audience: Some(arkret_wire::Audience::Single(
                "ak:did_core:web:station.example".to_owned(),
            )),
            proof_purpose: None,
            jws: "eyJhbGciOiJFZERTQSJ9..c2ln".to_owned(),
        };
        let bytes = outcome.proof_binding_bytes(&proof).unwrap();
        let transcript = String::from_utf8(bytes).unwrap();
        assert!(transcript.contains(ProofContextId::MIMI_IDENTIFIER_QUERY_OUTCOME_PROOF_V1));
        assert!(transcript.contains(ServiceOperationId::OPEN_MIMI_READ_IDENTIFIERS_V1));
    }

    #[test]
    fn the_identifier_outcome_transcript_excludes_its_own_proofs() {
        let mut outcome: MimiIdentifierQueryResponseBody =
            serde_json::from_value(identifier_outcome_value()).unwrap();
        let without_proofs = outcome.payload_digest().unwrap();
        outcome.proofs.push(PayloadProof {
            kind: proof_kind::DETACHED_JWS.to_owned(),
            verification_method: DidUrl::new("did:web:provider.example#key-1").unwrap(),
            payload_digest: without_proofs.clone(),
            created_at: Utc.timestamp_opt(1_800_000_000, 0).unwrap(),
            domain: None,
            audience: None,
            proof_purpose: None,
            jws: "eyJhbGciOiJFZERTQSJ9..c2ln".to_owned(),
        });
        assert_eq!(outcome.payload_digest().unwrap(), without_proofs);
        assert!(
            !outcome.unsigned_payload().unwrap()["matches"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn identifier_outcome_requires_has_more() {
        let mut missing = identifier_outcome_value();
        missing.as_object_mut().unwrap().remove("has_more");
        assert!(serde_json::from_value::<MimiIdentifierQueryResponseBody>(missing).is_err());
    }

    fn proxy_outcome_value() -> Value {
        json!({
            "download_ref": "provider-download-1",
            "download_request_headers": { "content-type": "application/octet-stream" },
            "expires_at": "2026-09-16T00:05:00.000Z"
        })
    }

    #[test]
    fn proxy_download_outcome_round_trips_in_schema_property_order() {
        let outcome: MimiProxyDownloadResponseBody =
            serde_json::from_value(proxy_outcome_value()).unwrap();
        assert_eq!(outcome.download_ref.as_str(), "provider-download-1");
        assert_eq!(outcome.download_request_headers.len(), 1);
        assert!(outcome.expires_at.is_some());
        assert_eq!(
            serde_json::to_value(&outcome).unwrap(),
            proxy_outcome_value()
        );
    }

    #[test]
    fn download_ref_is_the_only_required_proxy_member() {
        let mut missing = proxy_outcome_value();
        missing.as_object_mut().unwrap().remove("download_ref");
        assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(missing).is_err());

        let minimal = json!({ "download_ref": "provider-download-1" });
        let outcome: MimiProxyDownloadResponseBody =
            serde_json::from_value(minimal.clone()).unwrap();
        assert_eq!(serde_json::to_value(&outcome).unwrap(), minimal);

        let mut empty_ref = proxy_outcome_value();
        empty_ref
            .as_object_mut()
            .unwrap()
            .insert("download_ref".to_owned(), json!(""));
        assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(empty_ref).is_err());
    }

    #[test]
    fn proxy_download_header_values_are_non_empty_and_timestamps_canonical() {
        let mut empty_header = proxy_outcome_value();
        empty_header["download_request_headers"]
            .as_object_mut()
            .unwrap()
            .insert("content-type".to_owned(), json!(""));
        assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(empty_header).is_err());

        let mut loose = proxy_outcome_value();
        loose
            .as_object_mut()
            .unwrap()
            .insert("expires_at".to_owned(), json!("2026-09-16T00:05:00Z"));
        assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(loose).is_err());
    }

    #[test]
    fn a_sender_actor_id_is_a_complete_actor_identity() {
        let body: MimiSubmitMessageRequestBody =
            serde_json::from_value(submit_body_value()).unwrap();
        assert_eq!(
            body.sender_actor_id.as_account_id(),
            Some(&AccountId::new(
                DidCoreId::new("ak:did_core:webvh:z6mksender").unwrap(),
                DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            ))
        );
    }
}

include!("generated/mimi_operations_contracts.rs");

#[cfg(feature = "openapi")]
#[path = "generated/mimi_submit_openapi_contract.rs"]
mod submit_openapi;
