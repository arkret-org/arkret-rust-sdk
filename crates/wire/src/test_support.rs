//! Raw Event fixtures for conformance and deliberately invalid test inputs.
//!
//! Production authoring must use `arkret_event_draft::TypedEventDraft` or the
//! validated extension boundary. Keeping these helpers out of `impl Event`
//! makes the standard raw constructor unavailable as an ordinary API.

use arkret_canonical::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use crate::{AccountId, ActorId, DidCoreId, Event, EventId, Hash, Result, ScopeRef};

/// A deterministic encrypted Signal shape, not a cryptographic proof fixture.
/// Callers own the scope, sender, authority cut and complete time interval;
/// deliberately invalid variants should mutate the returned value explicitly.
#[allow(clippy::too_many_arguments)]
pub fn structural_signal_envelope_at(
    scope_ref: ScopeRef,
    sender_actor_id: ActorId,
    sender_device_id: crate::DeviceId,
    verification_method: crate::DidUrl,
    authority_commit_id: crate::StreamCommitId,
    signal_class: crate::SignalClass,
    sent_at: Timestamp,
    expires_at: Timestamp,
) -> crate::SignalEnvelope {
    crate::SignalEnvelope {
        scope_ref,
        sender_actor_id,
        sender_device_id: Some(sender_device_id),
        authority_commit_id,
        signal_class,
        sent_at,
        expires_at,
        encrypted_payload: crate::SignalEncryptedPayload {
            scheme: crate::SIGNAL_AEAD_SCHEME.to_owned(),
            key_ref: crate::SignalKeyRef {
                group_state_ref: "ak:event:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM".to_owned(),
            },
            purpose: crate::SIGNAL_AEAD_PURPOSE.to_owned(),
            aead_profile: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned(),
            epoch: 7,
            nonce: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext: "Q2lwaGVydGV4dFBsYWNlaG9sZGVy".to_owned(),
        },
        proof: crate::SignalProof {
            verification_method,
            domain: None,
            audience: None,
            signature: Some("A".repeat(86)),
            jws: None,
        },
    }
}

/// Structural storage-test Commit. Its artificial ID/digest/signature must
/// never be used to demonstrate accepted-chain or cryptographic validity.
pub fn structural_stream_commit_at(
    event: &Event,
    realm_id: crate::RealmId,
    position: u64,
    verification_method: crate::DidUrl,
    committed_at: Timestamp,
) -> crate::StreamCommit {
    crate::StreamCommit {
        producer_signer_fact_digest: None,
        commit_id: crate::StreamCommitId::from_digest([position as u8; 32]),
        stream_ref: crate::StreamRef::Realm { realm_id },
        stream_position: position,
        previous_commit_ref: Some(crate::StreamCommitId::from_digest([0x09; 32])),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: crate::StreamCommitAuthorityRef::GenesisOrChangeEvent(EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x61; 32],
        )),
        committed_at,
        signature: crate::DetachedObjectSignature {
            verification_method,
            created_at: committed_at,
            signature: crate::Base64UrlString::new("c2lnbmF0dXJl".to_owned()).unwrap(),
        },
    }
}

/// Shape-only Ed25519 Event carrier for wire fixtures. The ASCII digest
/// hex supplies exactly 64 deterministic bytes and is not a signature.
/// Verification fixtures must use a real signer.
#[doc(hidden)]
#[must_use]
pub fn structural_only_event_signature(event_digest: &Hash) -> String {
    let hex = event_digest.as_str().rsplit(':').next().unwrap_or_default();
    arkret_canonical::base64url_encode(hex.as_bytes())
}

/// Shape-only detached JWS for non-Event payload fixtures.
///
/// The signature segment is `payload_digest` itself, so the value is a function
/// of the bytes it claims to cover: a fixture cannot pin a constant that
/// survives an edit to those bytes, and no Ed25519 verifier can accept it.
/// A fixture whose case *is* that a signature verified must sign with a real
/// key. `arkret_test_kit::proof::StructuralOnlyPayloadSigner` emits this same
/// value through the `PayloadSigner` boundary and reports it as
/// `ProofFidelity::StructuralOnly`.
#[doc(hidden)]
#[must_use]
pub fn structural_only_detached_jws(payload_digest: &Hash) -> String {
    let digest_hex = payload_digest
        .as_str()
        .rsplit(':')
        .next()
        .unwrap_or_default();
    format!(
        "{}..{}",
        crate::ES256_DETACHED_JWS_HEADER,
        arkret_canonical::base64url_encode(digest_hex.as_bytes())
    )
}

/// Envelope metadata embedded in raw projection fixture payloads.
///
/// Serde owns the split so fixture callers do not hand-edit an Event digest
/// preimage or maintain another list of excluded Event members.
#[derive(Deserialize)]
struct RawProjectionFixtureEnvelope {
    #[serde(default)]
    sender: Option<String>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(flatten)]
    payload: serde_json::Map<String, Value>,
}

#[doc(hidden)]
pub struct RawProjectionFixtureParts {
    pub actor_id: Option<DidCoreId>,
    pub event_id: Option<EventId>,
    pub payload: Value,
}

/// Decode the test-only projection fixture overlay into explicit envelope
/// metadata and a clean Event payload object.
#[doc(hidden)]
pub fn split_raw_projection_fixture_payload(payload: Value) -> Result<RawProjectionFixtureParts> {
    let fixture: RawProjectionFixtureEnvelope =
        serde_json::from_value(payload).map_err(|error| {
            crate::WireError::Protocol(format!("invalid raw projection fixture: {error}"))
        })?;
    let actor_id = fixture.sender.map(DidCoreId::new).transpose()?;
    let event_id = fixture.event_id.map(EventId::new).transpose()?;
    Ok(RawProjectionFixtureParts {
        actor_id,
        event_id,
        payload: Value::Object(fixture.payload),
    })
}

#[doc(hidden)]
pub fn raw_event(
    kind: impl Into<String>,
    scope_ref: ScopeRef,
    actor_id: DidCoreId,
    station_id: DidCoreId,
    payload: Value,
) -> Result<Event> {
    Event::new(
        kind,
        scope_ref,
        ActorId::account(AccountId::new(actor_id, station_id)),
        payload,
    )
}

#[doc(hidden)]
pub fn raw_event_at(
    kind: impl Into<String>,
    scope_ref: ScopeRef,
    actor_id: DidCoreId,
    station_id: DidCoreId,
    payload: Value,
    created_at: Timestamp,
) -> Result<Event> {
    Event::new_at(
        kind,
        scope_ref,
        ActorId::account(AccountId::new(actor_id, station_id)),
        payload,
        created_at,
    )
}

/// Build a deterministic raw fixture Event from its complete ActorId.
#[doc(hidden)]
pub fn raw_event_for_actor_at(
    kind: impl Into<String>,
    scope_ref: ScopeRef,
    actor_id: ActorId,
    payload: Value,
    created_at: Timestamp,
) -> Result<Event> {
    Event::new_at(kind, scope_ref, actor_id, payload, created_at)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::split_raw_projection_fixture_payload;

    #[test]
    fn raw_projection_sender_rejects_a_did_instead_of_falling_back() {
        let error = split_raw_projection_fixture_payload(json!({
            "sender": "did:web:alice.example",
            "membership": "join"
        }))
        .err()
        .expect("a DID is not a stable Event actor id");

        assert!(
            error.to_string().contains("did:web:alice.example"),
            "{error}"
        );
    }

    #[test]
    fn raw_projection_sender_accepts_a_core_id_and_removes_the_overlay() {
        let parts = split_raw_projection_fixture_payload(json!({
            "sender": "ak:did_core:web:alice.example",
            "membership": "join"
        }))
        .expect("a stable core actor id is valid");

        assert_eq!(
            parts.actor_id.as_ref().map(|actor| actor.as_str()),
            Some("ak:did_core:web:alice.example")
        );
        assert_eq!(parts.payload, json!({"membership": "join"}));
    }

    #[test]
    fn raw_projection_event_id_rejects_an_invalid_overlay() {
        let error = split_raw_projection_fixture_payload(json!({
            "event_id": "event-not-typed",
            "membership": "join"
        }))
        .err()
        .expect("an invalid Event id must not fall back to a derived fixture id");

        assert!(error.to_string().contains("event-not-typed"), "{error}");
    }
}

// A structurally valid proofless Service resolution for shape-only fixtures.
// It does not authenticate a real governor or authorize any network route.
pub fn structural_service_resolution() -> crate::AuthenticatedServiceResolution {
    let did = crate::Did::new("did:web:structural-fixture.example").unwrap();
    let document = crate::W3cDidDocument::new(
        did.clone(),
        "#test",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&[9; 32]),
    );
    let digest = crate::did_document::normalized_did_document_digest(&document).unwrap();
    let version = format!(
        "synthetic-jcs-sha256:{}",
        digest.as_str().trim_start_matches("sha256:")
    );
    crate::AuthenticatedServiceResolution {
        service_id: crate::project_did_to_core_id(&did).unwrap(),
        service_kind: "station".into(),
        method_history_evidence: crate::ResolutionMethodHistoryEvidence::DidWebDocument {
            boundary: crate::ResolutionMethodEvidenceBoundary {
                from_method_history_head: digest.to_string(),
                from_version_id: version.clone(),
                to_method_history_head: digest.to_string(),
                to_version_id: version,
            },
            evidence: crate::DidBindingEvidenceReceipt {
                kind: crate::DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "web".into(),
                document_digest: digest,
                method_proofs: Vec::new(),
            },
        },
        normalized_did_document: document.try_into().unwrap(),
    }
}
