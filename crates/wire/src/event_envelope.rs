//! Event Envelope wire models.
//!
//! # Forward-compatibility policy for wire enums (per-enum, deliberate)
//!
//! The SDK intentionally uses **two different** forward-compatibility
//! strategies for enums that appear on the wire, and the split is per-enum
//! policy, not accident:
//!
//! - **`EventKind` keeps unknown values** (`EventKind::Unknown(String)`). The event-kind registry
//!   is an *open, growing* namespace: new `ak.*` kinds are added in ordinary spec revisions and
//!   vendor kinds exist by design. An older SDK deserialising a newer kind preserves the raw wire
//!   string instead of failing the whole envelope; whether an unknown *standard* kind is acceptable
//!   is the validation layer's decision (`schema_violation`), not the parser's.
//!
//! - **Closed-set wire enums hard-reject unknown values** (e.g. [`ScopeRef`], cursor purpose,
//!   subscribe frame kinds): no `#[serde(other)]` catch-all, so an unrecognised value fails
//!   deserialisation of the surrounding object. These enums gate authorization, scope and
//!   stream-control decisions; silently mapping an unknown value to a default could *widen* what
//!   the message is allowed to do. `conformance-profiles.md` requires implementations to reject
//!   illegal enum values — hard failure is the fail-closed behaviour, and a spec revision that
//!   extends a closed set is a coordinated upgrade, not a silent downgrade.
//!
//! Consequently: adding an event kind is a non-breaking registry evolution
//! (old SDKs keep parsing), while extending a closed-set enum intentionally
//! interrupts old parsers rather than letting them mis-authorize. The
//! affected enums additionally carry `#[non_exhaustive]` so downstream
//! `match` code is written with a fail-closed `_` arm from day one.

use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_identifiers::{
    AppletId, Did, DidCoreId, EventId, GrantId, Hash, RealmId, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, WireError};
use crate::events::kinds::EventKind;
use crate::primitives::{
    ActorId, Audience, ProducerEventProof, ProofBindingRequirements, SignatureBindingPayload,
};
use crate::{AuthorizationRef, MlsGroupId, SchemaId, canonical};

/// Full canonical Event Envelope bound, measured over the accepted envelope including every
/// producer proof.
///
/// See `zh/conformance/scalability-constraints.md` section 2.1.1.
pub const MAX_EVENT_ENVELOPE_BYTES: usize = 1024 * 1024;

/// Canonical body bound for `body_class=non_streaming_json` operations
/// (`scalability-constraints.md` section 2.1.2).
pub const MAX_OPERATION_CANONICAL_BODY_BYTES: usize = 8 * 1024 * 1024;

/// HTTP message content wire bound enforced before JSON parse
/// (`scalability-constraints.md` section 2.1.3).
pub const MAX_HTTP_MESSAGE_CONTENT_BYTES: usize = 16 * 1024 * 1024;

pub const MAX_EVENT_SUBMIT_BATCH: usize = 1_000;
pub const MAX_EVENT_RESOLVE: usize = 100;
pub const MAX_SEMANTIC_REFS: usize = 128;
pub const MAX_AUTHORIZED_BY_REFS: usize = 64;

pub const SEMANTIC_REF_ROLE_AUTHORIZED_BY: &str = "authorized_by";

pub fn validate_event_envelope_byte_len(byte_len: usize) -> Result<()> {
    if byte_len > MAX_EVENT_ENVELOPE_BYTES {
        return Err(WireError::ProtocolCode {
            code: crate::ErrorCode::PayloadTooLarge,
            message: format!(
                "event envelope exceeds v1 maximum of {MAX_EVENT_ENVELOPE_BYTES} bytes"
            ),
        });
    }
    Ok(())
}

pub fn validate_event_submit_batch_count(count: usize) -> Result<()> {
    if count > MAX_EVENT_SUBMIT_BATCH {
        return Err(WireError::Protocol(format!(
            "event submit batch exceeds v1 maximum of {MAX_EVENT_SUBMIT_BATCH} events"
        )));
    }
    Ok(())
}

pub fn validate_semantic_ref_count(count: usize) -> Result<()> {
    if count > MAX_SEMANTIC_REFS {
        return Err(WireError::Protocol(format!(
            "semantic_refs exceeds v1 maximum of {MAX_SEMANTIC_REFS} entries"
        )));
    }
    Ok(())
}

pub fn validate_authorized_by_ref_count(count: usize) -> Result<()> {
    if count > MAX_AUTHORIZED_BY_REFS {
        return Err(WireError::Protocol(format!(
            "authorized_by semantic_refs exceeds v1 maximum of {MAX_AUTHORIZED_BY_REFS} entries"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SemanticRef {
    pub id: String,
    pub role: String,
    #[serde(default = "default_event_ref_critical")]
    pub critical: bool,
}

/// Audience shape used by Applet publication artifacts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EventProofAudience {
    Single(String),
    Multiple(Vec<String>),
}

impl SemanticRef {
    pub fn new(id: impl Into<String>, role: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            role: role.into(),
            critical: true,
        }
    }

    pub fn authorized_by_grant(grant_id: GrantId) -> Self {
        Self::new(grant_id.to_string(), SEMANTIC_REF_ROLE_AUTHORIZED_BY)
    }
}

fn default_event_ref_critical() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "EventWire")]
pub struct Event {
    pub event_id: EventId,
    pub kind: EventKind,
    /// Producer-declared and producer-signed security scope of this Event.
    ///
    /// It is part of the canonical digest transcript: rewriting it invalidates
    /// every proof. Receivers MUST additionally recompute the scope from the
    /// payload and accepted references and reject a signed-but-wrong scope
    /// (`conformance/encoding.md` §6).
    pub scope_ref: ScopeRef,
    pub actor_id: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_by: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_ref: Option<AuthorizationRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applet_id: Option<AppletId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<BTreeMap<String, Value>>,
    #[serde(serialize_with = "crate::serde_helpers::serialize_canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_refs: Vec<SemanticRef>,
    pub payload: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer_proof: Option<ProducerEventProof>,
}

/// Minimal accepted-Event facts needed by the registry effect projector.
///
/// This is deliberately not an authorable Event and carries no producer proof. It
/// preserves the accepted authorization
/// reference needed by registry effects without fabricating a new signed
/// [`Event`].
#[derive(Clone, Debug, PartialEq)]
pub struct ProjectedEventInput {
    pub kind: EventKind,
    pub event_id: EventId,
    pub actor_id: ActorId,
    pub authorization_ref: Option<AuthorizationRef>,
    pub scope_ref: ScopeRef,
    pub created_at: Timestamp,
    pub payload: BTreeMap<String, Value>,
    pub semantic_refs: Vec<SemanticRef>,
}

impl ProjectedEventInput {
    pub fn realm_id(&self) -> Option<RealmId> {
        match self.scope_ref {
            ScopeRef::RealmGenesis if self.kind == EventKind::RealmCreate => {
                Some(derive_genesis_realm_id(&self.event_id))
            }
            _ => self.scope_ref.realm_id().cloned(),
        }
    }

    pub fn require_realm_id(&self) -> Result<RealmId> {
        self.realm_id()
            .ok_or_else(|| WireError::Protocol("expected a Realm Event".into()))
    }

    pub fn stream_ref(&self) -> Result<crate::StreamRef> {
        self.validate_genesis_scope()?;
        crate::StreamRef::from_scope(&self.scope_ref, self.realm_id())
    }

    fn validate_genesis_scope(&self) -> Result<()> {
        if let ScopeRef::Call { parent_scope, .. } = &self.scope_ref {
            parent_scope.validate_chat()?;
            if !matches!(self.kind, EventKind::MlsGenesis | EventKind::MlsCommit) {
                return Err(WireError::Protocol(
                    "Call scope requires an MLS handshake Event".into(),
                ));
            }
        }
        if (self.kind == EventKind::RealmCreate) != (self.scope_ref == ScopeRef::RealmGenesis) {
            return Err(WireError::Protocol(
                "creation kind and genesis scope must agree".into(),
            ));
        }
        Ok(())
    }
}
impl From<&Event> for ProjectedEventInput {
    fn from(event: &Event) -> Self {
        Self {
            kind: event.kind.clone(),
            event_id: event.event_id.clone(),
            actor_id: event.actor_id.clone(),
            authorization_ref: event.authorization_ref.clone(),
            scope_ref: event.scope_ref.clone(),
            created_at: event.created_at,
            payload: event.payload.clone(),
            semantic_refs: event.semantic_refs.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum DidBindingEvidenceKind {
    #[serde(rename = "ak.did.binding_evidence.v1")]
    AkDidBindingEvidenceV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum DidBindingMethodProofKind {
    WebvhLog,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DidBindingWitness {
    pub witness_did: Did,
    pub controlling_organization_did: Did,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DidBindingMethodProof {
    pub kind: DidBindingMethodProofKind,
    pub history_head: String,
    pub witnesses: Vec<DidBindingWitness>,
    pub witness_proofs_digest: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DidBindingEvidenceReceipt {
    pub kind: DidBindingEvidenceKind,
    pub method: String,
    pub document_digest: Hash,
    pub method_proofs: Vec<DidBindingMethodProof>,
}

/// Client-authored registration evidence before the Account Authority assigns
/// the registry acceptance time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RegistrationDidEvidenceDraft {
    pub principal_id: DidCoreId,
    pub did: Did,
    pub adapter_version: String,
    pub method_history_head: String,
    pub version_id: String,
    pub control_key_digest: Hash,
    pub method_evidence: DidBindingEvidenceReceipt,
    pub control_proof: crate::ProtocolSignature,
}

impl RegistrationDidEvidenceDraft {
    pub fn validate_shape(&self) -> Result<()> {
        validate_registration_did_evidence_fields(
            &self.principal_id,
            &self.did,
            &self.adapter_version,
            &self.method_history_head,
            &self.version_id,
            &self.method_evidence,
            &self.control_proof,
        )
    }

    pub fn method_evidence_digest(&self) -> Result<Hash> {
        self.validate_shape()?;
        Hash::new(canonical::canonical_sha256(&self.method_evidence)?).map_err(Into::into)
    }

    pub fn canonical_control_proof_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        let value = serde_json::json!({
            "context": crate::ProofContextId::REGISTRATION_DID_EVIDENCE_CONTROL_PROOF_V1,
            "principal_id": &self.principal_id,
            "did": &self.did,
            "adapter_version": &self.adapter_version,
            "method_history_head": &self.method_history_head,
            "version_id": &self.version_id,
            "control_key_digest": &self.control_key_digest,
            "method_evidence_digest": self.method_evidence_digest()?,
            "verification_method": &self.control_proof.verification_method,
            "created_at": canonical::format_timestamp_canonical(self.control_proof.created_at),
        });
        Ok(canonical::canonical_json_bytes(&value)?)
    }

    /// Attach the registry's own original acceptance time. That instant and
    /// `control_proof.created_at` come from independent Authority clocks, so
    /// their order is never compared.
    pub fn accept(self, accepted_at: Timestamp) -> Result<RegistrationDidEvidence> {
        self.validate_shape()?;
        self.finish(RegistrationTime::Accepted(accepted_at))
    }

    /// Freeze the time the owning verifier first durably accepted an existing DID.
    pub fn finalize_published(self, validated_at: Timestamp) -> Result<RegistrationDidEvidence> {
        self.finish(RegistrationTime::Validated(validated_at))
    }

    fn finish(self, time: RegistrationTime) -> Result<RegistrationDidEvidence> {
        let evidence = RegistrationDidEvidence {
            principal_id: self.principal_id,
            did: self.did,
            adapter_version: self.adapter_version,
            time,
            method_history_head: self.method_history_head,
            version_id: self.version_id,
            control_key_digest: self.control_key_digest,
            method_evidence: self.method_evidence,
            control_proof: self.control_proof,
        };
        evidence.validate_shape()?;
        Ok(evidence)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegistrationTime {
    Accepted(Timestamp),
    Validated(Timestamp),
}

/// Frozen DID evidence captured when this PCR registration was accepted.
/// It is historical input: verifiers must never replace it with a current DID
/// document or current method head.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RegistrationEvidenceWire")]
pub struct RegistrationDidEvidence {
    pub principal_id: DidCoreId,
    pub did: Did,
    pub adapter_version: String,
    time: RegistrationTime,
    pub method_history_head: String,
    pub version_id: String,
    pub control_key_digest: Hash,
    pub method_evidence: DidBindingEvidenceReceipt,
    pub control_proof: crate::ProtocolSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
struct AcceptedRegistrationDidEvidence {
    pub principal_id: DidCoreId,
    pub did: Did,
    pub adapter_version: String,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub method_history_head: String,
    pub version_id: String,
    pub control_key_digest: Hash,
    pub method_evidence: DidBindingEvidenceReceipt,
    pub control_proof: crate::ProtocolSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
struct PublishedRegistrationDidEvidence {
    pub principal_id: DidCoreId,
    pub did: Did,
    pub adapter_version: String,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub validated_at: Timestamp,
    pub method_history_head: String,
    pub version_id: String,
    pub control_key_digest: Hash,
    pub method_evidence: DidBindingEvidenceReceipt,
    pub control_proof: crate::ProtocolSignature,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
enum RegistrationEvidenceWire {
    Accepted(AcceptedRegistrationDidEvidence),
    Published(PublishedRegistrationDidEvidence),
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for RegistrationDidEvidence {
    fn to_schema(
        components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        RegistrationEvidenceWire::to_schema(components)
    }
}

impl TryFrom<RegistrationEvidenceWire> for RegistrationDidEvidence {
    type Error = WireError;
    fn try_from(wire: RegistrationEvidenceWire) -> Result<Self> {
        let evidence = match wire {
            RegistrationEvidenceWire::Accepted(value) => Self {
                principal_id: value.principal_id,
                did: value.did,
                adapter_version: value.adapter_version,
                method_history_head: value.method_history_head,
                version_id: value.version_id,
                control_key_digest: value.control_key_digest,
                method_evidence: value.method_evidence,
                control_proof: value.control_proof,
                time: RegistrationTime::Accepted(value.accepted_at),
            },
            RegistrationEvidenceWire::Published(value) => Self {
                principal_id: value.principal_id,
                did: value.did,
                adapter_version: value.adapter_version,
                method_history_head: value.method_history_head,
                version_id: value.version_id,
                control_key_digest: value.control_key_digest,
                method_evidence: value.method_evidence,
                control_proof: value.control_proof,
                time: RegistrationTime::Validated(value.validated_at),
            },
        };
        evidence.validate_shape()?;
        Ok(evidence)
    }
}

impl Serialize for RegistrationDidEvidence {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_shape().map_err(serde::ser::Error::custom)?;
        match self.time {
            RegistrationTime::Accepted(accepted_at) => AcceptedRegistrationDidEvidence {
                accepted_at,
                principal_id: self.principal_id.clone(),
                did: self.did.clone(),
                adapter_version: self.adapter_version.clone(),
                method_history_head: self.method_history_head.clone(),
                version_id: self.version_id.clone(),
                control_key_digest: self.control_key_digest.clone(),
                method_evidence: self.method_evidence.clone(),
                control_proof: self.control_proof.clone(),
            }
            .serialize(serializer),
            RegistrationTime::Validated(validated_at) => PublishedRegistrationDidEvidence {
                validated_at,
                principal_id: self.principal_id.clone(),
                did: self.did.clone(),
                adapter_version: self.adapter_version.clone(),
                method_history_head: self.method_history_head.clone(),
                version_id: self.version_id.clone(),
                control_key_digest: self.control_key_digest.clone(),
                method_evidence: self.method_evidence.clone(),
                control_proof: self.control_proof.clone(),
            }
            .serialize(serializer),
        }
    }
}

impl RegistrationDidEvidence {
    pub fn accepted_at(&self) -> Option<Timestamp> {
        match self.time {
            RegistrationTime::Accepted(at) => Some(at),
            RegistrationTime::Validated(_) => None,
        }
    }

    pub fn validated_at(&self) -> Option<Timestamp> {
        match self.time {
            RegistrationTime::Validated(at) => Some(at),
            RegistrationTime::Accepted(_) => None,
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        validate_registration_did_evidence_fields(
            &self.principal_id,
            &self.did,
            &self.adapter_version,
            &self.method_history_head,
            &self.version_id,
            &self.method_evidence,
            &self.control_proof,
        )
    }

    pub fn canonical_digest(&self) -> Result<Hash> {
        self.validate_shape()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }

    pub fn draft(&self) -> RegistrationDidEvidenceDraft {
        RegistrationDidEvidenceDraft {
            principal_id: self.principal_id.clone(),
            did: self.did.clone(),
            adapter_version: self.adapter_version.clone(),
            method_history_head: self.method_history_head.clone(),
            version_id: self.version_id.clone(),
            control_key_digest: self.control_key_digest.clone(),
            method_evidence: self.method_evidence.clone(),
            control_proof: self.control_proof.clone(),
        }
    }

    pub fn canonical_control_proof_signing_bytes(&self) -> Result<Vec<u8>> {
        self.draft().canonical_control_proof_signing_bytes()
    }
}

fn validate_registration_did_evidence_fields(
    principal_id: &DidCoreId,
    did: &Did,
    adapter_version: &str,
    method_history_head: &str,
    version_id: &str,
    method_evidence: &DidBindingEvidenceReceipt,
    control_proof: &crate::ProtocolSignature,
) -> Result<()> {
    let controller = control_proof
        .verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol("registration control proof has no fragment".to_owned())
        })?;
    let mut witness_ids = BTreeSet::new();
    if did.method() != "webvh"
        || adapter_version != "did:webvh:1.0"
        || method_history_head.trim().is_empty()
        || version_id.trim().is_empty()
        || project_did_to_core_id(did)? != *principal_id
        || controller != did.as_str()
        || !crate::is_compact_detached_jws(&control_proof.jws)
        || method_evidence.method != did.method()
        || method_evidence.method_proofs.iter().any(|proof| {
            proof.history_head.is_empty()
                || proof
                    .witnesses
                    .windows(2)
                    .any(|pair| pair[0].witness_did.as_str() >= pair[1].witness_did.as_str())
                || proof
                    .witnesses
                    .iter()
                    .any(|witness| !witness_ids.insert(witness.witness_did.as_str().to_owned()))
        })
    {
        return Err(WireError::Protocol(
            "registration DID evidence shape or identity binding mismatch".to_owned(),
        ));
    }
    if method_evidence.method_proofs.len() != 1
        || method_evidence.method_proofs[0].history_head != method_history_head
    {
        return Err(WireError::Protocol(
            "registration DID evidence requires the exact WebVH method proof".to_owned(),
        ));
    }
    Ok(())
}

/// Derive the Realm id of an `ak.realm.create` from its own signed content.
///
/// Every Realm kind, including principal and Agent control Realms, is
/// event-derived. The high nibble of the token header is reserved and remains
/// zero; no DID-subject-derived address branch exists.
pub fn derive_genesis_realm_id(event_id: &EventId) -> RealmId {
    RealmId::from_event_id(event_id)
}

/// The Event digest preimage of `conformance/encoding.md` §6, computed from a
/// wire envelope that is already JSON.
///
/// This is the **only** implementation of the exclusion rule. It exists as a
/// `Value -> Value` function, not just as [`Event::digest_payload`], because
/// every verifier that holds an envelope it has not parsed into [`Event`] used
/// to delete the excluded fields by hand — and every hand-rolled copy drifted
/// from the rule at a different point (one forgot `event_id`, one hashed the
/// envelope itself). A drifted preimage does not
/// fail loudly: it produces bytes no other implementation can reproduce, so a
/// valid signature verifies as invalid.
///
/// The excluded set and the reason each field is in it:
///
/// * `producer_proof` — the signature cannot cover itself.
/// * `event_id` — §4.0 derives the id *from this digest*, so leaving it in would put a function of
///   the digest inside the digest's own input.
///
/// Everything else, `scope_ref` included, stays inside the transcript.
pub fn event_digest_preimage(envelope: &Value) -> Result<Value> {
    let Value::Object(map) = envelope else {
        return Err(WireError::Protocol(
            "Event digest preimage input must be a JSON object envelope".to_owned(),
        ));
    };
    if crate::generated::preimage_commitment_at(
        "schemas/event-envelope.schema.json",
        "/properties/event_id",
    ) != Some(crate::generated::PreimageCommitment::EnvelopeOmission)
    {
        return Err(WireError::Protocol(
            "generated Event preimage contract does not omit event_id".to_owned(),
        ));
    }
    let mut map = map.clone();
    map.remove("event_id");
    map.remove("producer_proof");
    Ok(Value::Object(map))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventWire {
    pub event_id: EventId,
    pub kind: String,
    pub scope_ref: ScopeRef,
    pub actor_id: ActorId,
    #[serde(default)]
    pub executed_by: Option<ActorId>,
    #[serde(default)]
    pub authorization_ref: Option<AuthorizationRef>,
    #[serde(default)]
    pub applet_id: Option<AppletId>,
    #[serde(default)]
    pub external_ref: Option<BTreeMap<String, Value>>,
    #[serde(deserialize_with = "crate::serde_helpers::deserialize_canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(default)]
    pub semantic_refs: Option<Vec<SemanticRef>>,
    pub payload: BTreeMap<String, Value>,
    #[serde(default)]
    pub producer_proof: Option<ProducerEventProof>,
}

impl TryFrom<EventWire> for Event {
    type Error = String;

    fn try_from(wire: EventWire) -> std::result::Result<Self, Self::Error> {
        let kind = EventKind::from_wire(&wire.kind);
        let semantic_refs = match wire.semantic_refs {
            None => Vec::new(),
            Some(semantic_refs) if semantic_refs.is_empty() => {
                return Err("semantic_refs must be omitted when empty".to_owned());
            }
            Some(semantic_refs) => semantic_refs,
        };
        let event = Self {
            event_id: wire.event_id,
            kind,
            scope_ref: wire.scope_ref,
            actor_id: wire.actor_id,
            executed_by: wire.executed_by,
            authorization_ref: wire.authorization_ref,
            applet_id: wire.applet_id,
            external_ref: wire.external_ref,
            created_at: wire.created_at,
            semantic_refs,
            payload: wire.payload,
            producer_proof: wire.producer_proof,
        };
        event.validate_applet_provenance_invariants()?;
        event.validate_payload_scope().map_err(|e| e.to_string())?;
        event
            .validate_principal_control_genesis_shape()
            .map_err(|error| error.to_string())?;
        Ok(event)
    }
}

/// Security scope binding used by the protocol wherever a Realm or Sidecar
/// scope is named (`schemas/event-envelope.schema.json` `$defs.scope_ref` and
/// the byte-identical `effective_scope` definitions of the object schemas).
///
/// On an [`Event`] the value is producer-declared, producer-signed and part of
/// the canonical digest transcript. On a materialized object projection the
/// same value is reducer-written and read-only; the shape is identical, so one
/// type serves both roles and they cannot drift apart.
///
/// The wire form is an internally-tagged JSON object on `kind`:
/// - `{ "kind": "realm", "realm_id": "ak:realm:..." }`
/// - `{ "kind": "realm_genesis" }`
/// - `{ "kind": "realm_control", "realm_id": "ak:realm:..." }`
/// - `{ "kind": "call", "parent_scope": ..., "call_id": "ak:call:..." }`
///
/// `#[non_exhaustive]`: a future spec revision may register additional scope
/// kinds. Downstream `match` expressions MUST carry a `_` arm with
/// fail-closed semantics (treat an unrecognised scope as out-of-scope /
/// denied, never as Realm-wide). Deserialisation itself stays closed-set: an
/// unknown `kind` still fails the parse.
///
/// `#[serde(deny_unknown_fields)]` is deliberate: the schema declares
/// `additionalProperties: false` on both variants, and a signed scope that
/// silently absorbs an unrecognised member would let a producer smuggle
/// unverified routing data through the digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ScopeRef {
    /// Genesis scope for `ak.realm.create` only.
    ///
    /// It carries no `realm_id` because the receiver derives the Realm id from
    /// this Event (collaboration) or the signed actor DID (PCR), per
    /// `zh/models/realm-and-space.md` section 2.5.0. The uniform omission also
    /// prevents the collaboration digest cycle.
    RealmGenesis,
    /// Realm-default security scope.
    Realm { realm_id: RealmId },
    /// Private Applet actor control stream, never an MLS or business scope.
    RealmControl { realm_id: RealmId },
    /// An ephemeral MLS group governed by the parent stream. Never a stream itself.
    Call {
        #[serde(
            serialize_with = "ScopeRef::serialize_chat",
            deserialize_with = "ScopeRef::deserialize_parent"
        )]
        parent_scope: Box<ScopeRef>,
        call_id: crate::CallId,
    },
}

impl ScopeRef {
    pub fn call(parent_scope: Self, call_id: crate::CallId) -> Result<Self> {
        parent_scope.validate_chat()?;
        Ok(Self::Call {
            parent_scope: Box::new(parent_scope),
            call_id,
        })
    }

    /// The authority that owns this MLS group. A Call never authorizes parent chat access.
    pub fn authority_scope(&self) -> &Self {
        match self {
            Self::Call { parent_scope, .. } => parent_scope,
            _ => self,
        }
    }

    pub fn validate_chat(&self) -> Result<()> {
        match self {
            Self::Realm { .. } => Ok(()),
            _ => Err(WireError::Protocol("expected an established Realm".into())),
        }
    }

    pub fn serialize_chat<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_chat().map_err(serde::ser::Error::custom)?;
        self.serialize(serializer)
    }

    pub fn deserialize_chat<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        enum ChatScope {
            Realm { realm_id: RealmId },
        }
        Ok(match ChatScope::deserialize(deserializer)? {
            ChatScope::Realm { realm_id } => Self::Realm { realm_id },
        })
    }

    fn deserialize_parent<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Box<Self>, D::Error> {
        Self::deserialize_chat(deserializer).map(Box::new)
    }

    /// The public governance stream of a known Realm.
    pub fn realm(realm_id: RealmId) -> Self {
        Self::Realm { realm_id }
    }

    /// MLS `group_id` derivation domain separator, `zh/models/realm-and-space.md`
    /// section 2.2. The trailing `0x00` separates it from the scope key bytes,
    /// which are printable ASCII and therefore cannot contain it.
    pub const MLS_GROUP_ID_DOMAIN: &'static str = "ak.mls.group_id.v1";

    /// Byte-exact v1 MLS security-scope key.
    ///
    /// All effective scopes use the bytes of their canonical, fully typed identifier.
    pub fn canonical_effective_scope_key_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.effective_scope_key()?.as_bytes().to_vec())
    }

    /// Native Realm or Call identifier for effective MLS scope storage.
    pub fn effective_scope_key(&self) -> Result<&str> {
        match self {
            Self::RealmGenesis | Self::RealmControl { .. } => Err(WireError::Protocol(
                "genesis and Realm control streams have no executable MLS security scope"
                    .to_owned(),
            )),
            Self::Call {
                parent_scope,
                call_id,
            } => {
                parent_scope.validate_chat()?;
                Ok(call_id.as_str())
            }
            Self::Realm { realm_id } => Ok(realm_id.as_str()),
        }
    }

    /// Raw RFC 9420 `group_id` bytes for this effective security scope.
    ///
    /// `SHA-256(UTF8("ak.mls.group_id.v1") || 0x00 || scope_key_bytes)`, always
    /// 32 bytes. This is what an MLS group is actually created with; the
    /// base64url spelling below is only how the same value is carried on the
    /// wire.
    ///
    /// The digest is one-way by design (`zh/models/realm-and-space.md` section
    /// 2.2): a `group_id` observed on the delivery path MUST NOT reveal which
    /// Realm or Sidecar it belongs to. Nothing may recover the scope
    /// from it — a consumer that needs the scope has to be told, not decode.
    /// SHA-256 is fixed here and does **not** follow the Realm
    /// `digest_algorithm`.
    pub fn canonical_mls_group_id_bytes(&self) -> Result<[u8; 32]> {
        let scope_key = self.canonical_effective_scope_key_bytes()?;
        Ok(arkret_canonical::sha256_bytes_from_slices(&[
            Self::MLS_GROUP_ID_DOMAIN.as_bytes(),
            &[0x00],
            &scope_key,
        ]))
    }

    /// Deterministic MLS `group_id` for this effective security scope, in the
    /// wire spelling: base64url without padding, therefore always exactly 43
    /// characters (`common-ids.schema.json#/$defs/mls_group_id`).
    ///
    /// This is the only accepted formula. The pre-2218 reversible encoding —
    /// base64url of the scope key bytes themselves — is not a second spelling
    /// of the same field, and a verifier MUST NOT pick between the two by
    /// string length, group epoch or local state: it recomputes this and
    /// rejects anything else.
    pub fn canonical_mls_group_id(&self) -> Result<MlsGroupId> {
        MlsGroupId::new(crate::base64url::base64url_encode(
            self.canonical_mls_group_id_bytes()?,
        ))
        .map_err(|message| WireError::Protocol(message.to_owned()))
    }

    /// The RFC handshake wire format required by this effective scope.
    ///
    /// Realms use the public-handshake contract. Sidecar independently
    /// requires PublicMessage within its restricted disclosure and participant
    /// authority contract; this never grants a parent Realm member access.
    /// The hashed group id carries no scope or policy information.
    pub fn requires_public_mls_handshake(&self) -> Result<bool> {
        match self {
            Self::RealmGenesis | Self::RealmControl { .. } => Err(WireError::Protocol(
                "genesis and Realm control streams have no executable MLS security scope"
                    .to_owned(),
            )),
            Self::Call { parent_scope, .. } => parent_scope.validate_chat().map(|()| true),
            Self::Realm { .. } => Ok(true),
        }
    }

    /// Return the id only for the ordinary Realm scope variant, never a
    /// private control scope. This is a wire shape predicate, not a
    /// Realm-purpose, membership or authority check.
    pub fn as_realm_scope(&self) -> Option<&RealmId> {
        match self {
            Self::Realm { realm_id } => Some(realm_id),
            _ => None,
        }
    }

    /// Only Realm streams carry a Realm identifier. Use Event::realm_id for genesis.
    pub fn realm_id(&self) -> Option<&RealmId> {
        match self {
            Self::Realm { realm_id } | Self::RealmControl { realm_id } => Some(realm_id),
            Self::Call { parent_scope, .. } => parent_scope.as_realm_scope(),
            Self::RealmGenesis => None,
        }
    }

    pub fn require_realm_id(&self) -> Result<&RealmId> {
        self.realm_id()
            .ok_or_else(|| WireError::Protocol("expected a Realm stream".into()))
    }
}

#[cfg(test)]
mod scope_mls_group_id_tests {
    use super::*;

    #[test]
    fn realm_control_is_a_separate_commit_stream_without_mls_scope() {
        let (realm, ..) = kat_scopes();
        let realm_id = realm.require_realm_id().unwrap().clone();
        let private = ScopeRef::RealmControl {
            realm_id: realm_id.clone(),
        };
        let stream = crate::StreamRef::from_scope(&private, None).unwrap();
        assert_eq!(
            stream,
            crate::StreamRef::RealmControl {
                realm_id: realm_id.clone()
            }
        );
        assert_eq!(stream.scope_ref(), private);
        assert_eq!(stream.realm_id(), Some(&realm_id));
        assert_ne!(stream, crate::StreamRef::from_scope(&realm, None).unwrap());
        assert!(private.canonical_effective_scope_key_bytes().is_err());
        assert!(private.canonical_mls_group_id().is_err());
        assert!(private.requires_public_mls_handshake().is_err());
        let value = serde_json::json!({"kind":"realm_control", "realm_id":realm_id});
        assert_eq!(serde_json::to_value(&private).unwrap(), value);
        assert_eq!(serde_json::from_value::<ScopeRef>(value).unwrap(), private);
    }

    fn kat_scopes() -> (ScopeRef, ScopeRef) {
        let realm_id =
            RealmId::new("ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5").unwrap();
        let sidecar_realm_id =
            RealmId::new("ak:realm:AUD2WOhX-Xh47vBHtRJPMRfXRQXGiOWQqOrJGJnE8CaI").unwrap();
        (
            ScopeRef::Realm { realm_id },
            ScopeRef::Realm {
                realm_id: sidecar_realm_id,
            },
        )
    }

    /// `ak.vector.mls.group_id_derivation_kat.v1`, pinned to the expected
    /// values of `fixtures/mls-group-id-derivation-fixture.json` rather than to
    /// a second copy of the formula, so a drift in either direction shows up as
    /// a changed constant instead of passing silently.
    #[test]
    fn group_id_derivation_matches_the_spec_known_answer_tests() {
        let (realm, sidecar) = kat_scopes();

        for (scope, scope_key_hex, group_id) in [
            (
                &realm,
                "616b3a7265616c6d3a41633161434b386151646e6b59496d7664483344466a71346a4443503139387058595743477a477556796a35",
                "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4",
            ),
            (
                &sidecar,
                "616b3a7265616c6d3a41554432574f68582d5868343776424874524a504d52665852515847694f5751714f724a474a6e4538436149",
                "iN0BJELqzCjD51Dxheawjcre9zmSdvU9dHOZO9vstI8",
            ),
        ] {
            assert_eq!(
                hex::encode(scope.canonical_effective_scope_key_bytes().unwrap()),
                scope_key_hex,
                "{scope:?}"
            );
            assert_eq!(
                scope.canonical_mls_group_id().unwrap().as_str(),
                group_id,
                "{scope:?}"
            );
            // The wire spelling is exactly the base64url of the raw bytes an
            // MLS group is created with; the two never diverge.
            assert_eq!(
                crate::base64url::base64url_encode(scope.canonical_mls_group_id_bytes().unwrap()),
                group_id
            );
            assert_eq!(scope.canonical_mls_group_id().unwrap().as_str().len(), 43);
        }
    }

    /// `ak.vector.mls.group_id_reversible_formula_rejected.v1`: the pre-2218
    /// encoding decodes straight back to the scope id, and is not a second
    /// accepted spelling of the same field.
    #[test]
    fn the_reversible_pre_2218_encoding_is_not_a_second_spelling() {
        let (realm, ..) = kat_scopes();
        let offered = "YWs6cmVhbG06QWMxYUNLOGFRZG5rWUltdmRIM0RGanE0akRDUDE5OHBYWVdDR3pHdVZ5ajU";
        assert_eq!(
            offered,
            crate::base64url::base64url_encode(
                realm.canonical_effective_scope_key_bytes().unwrap()
            ),
            "the negative case must really be the old formula"
        );
        assert_ne!(realm.canonical_mls_group_id().unwrap().as_str(), offered);
        // It is not even a well-formed mls_group_id, so it fails closed at the
        // type boundary before any comparison is reached.
        assert!(MlsGroupId::new(offered).is_err());
    }

    #[test]
    fn handshake_visibility_is_a_property_of_the_scope_not_of_the_group_id() {
        let (realm, sidecar) = kat_scopes();
        assert!(realm.requires_public_mls_handshake().unwrap());
        assert!(sidecar.requires_public_mls_handshake().unwrap());
        assert!(
            ScopeRef::RealmGenesis
                .requires_public_mls_handshake()
                .is_err()
        );
    }

    #[test]
    fn genesis_has_no_executable_mls_scope() {
        assert!(ScopeRef::RealmGenesis.canonical_mls_group_id().is_err());
        assert!(
            ScopeRef::RealmGenesis
                .canonical_mls_group_id_bytes()
                .is_err()
        );
        assert!(
            ScopeRef::RealmGenesis
                .canonical_effective_scope_key_bytes()
                .is_err()
        );
    }
}

/// A canonical-shaped `event_id` that stands in while the real one is being
/// derived. It never enters a digest preimage, so its value is arbitrary — it
/// only has to parse.
const PLACEHOLDER_EVENT_ID: &str = "ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Verification-method fragment prefix that marks an Account Device key shape.
pub const ACCOUNT_DEVICE_METHOD_FRAGMENT_PREFIX: &str = "ak:device:";

/// Account Device shape of the actual Event producer; this does not prove its role.
///
/// It exists exactly when the actual signer (`executed_by`, else `actor_id`)
/// is an Account and the producer proof method fragment is an `ak:device:`
/// id. Human and accepted Applet-managed Device producers share this shape. Role and
/// native provenance must be established independently. Every device producer resolves through
/// this one rule; there is no Control / Data split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDeviceProducer {
    pub account_id: crate::AccountId,
    pub device_id: arkret_identifiers::DeviceId,
}

/// Enforce the same external protocol token on every inbound and outbound carrier.
pub mod applet_protocol {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
        if !super::valid_ghost_protocol(value) {
            return Err(serde::ser::Error::custom("invalid Applet protocol"));
        }
        serializer.serialize_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        let value = String::deserialize(deserializer)?;
        if !super::valid_ghost_protocol(&value) {
            return Err(serde::de::Error::custom("invalid Applet protocol"));
        }
        Ok(value)
    }
}

/// External protocol token shared by Ghost registration and signed business Events.
#[must_use]
pub fn valid_ghost_protocol(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
        })
}

impl Event {
    /// Private Realm genesis is excluded from ordinary replication.
    pub fn is_sidecar_genesis(&self) -> bool {
        self.kind == EventKind::RealmCreate
            && self
                .payload
                .get("object")
                .and_then(|v| v.get("purpose"))
                .and_then(Value::as_str)
                == Some("sidecar")
    }

    /// Actor whose key signed the producer proof.
    #[must_use]
    pub fn actual_signer(&self) -> &ActorId {
        self.executed_by.as_ref().unwrap_or(&self.actor_id)
    }

    /// Returns the declared gateway for a well-shaped Ghost business envelope.
    /// Installation, channel, Device and grant evidence are checked separately.
    #[must_use]
    pub fn ghost_gateway(&self) -> Option<&ActorId> {
        let ghost = self.actor_id.as_realm_ghost_id()?;
        let gateway = self.executed_by.as_ref()?;
        let source = self.external_ref.as_ref()?;
        let field = |name: &str| source.get(name).and_then(Value::as_str);
        let identifier =
            |value: &str| crate::validate_bounded_non_typed_identifier(value, 256).is_ok();
        (gateway.as_realm_actor_id()?.realm_id == ghost.realm_id
            && matches!(&self.scope_ref, ScopeRef::Realm { realm_id } if realm_id == &ghost.realm_id)
            && self.applet_id.is_some()
            && self.authorization_ref.is_some()
            && field("protocol").is_some_and(valid_ghost_protocol)
            && field("instance_id").is_some_and(identifier)
            && field("location_id").is_some_and(identifier)
            && source.keys().all(|k| matches!(k.as_str(),
                "protocol" | "instance_id" | "location_id" | "event_id"))
            && source.get("event_id").is_none_or(|id| id.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with("ak:")))
            && matches!(self.kind, EventKind::MessageCreate | EventKind::MessageRedact
                | EventKind::MessageRevise | EventKind::ReactionAdd | EventKind::ReactionRemove))
            .then_some(gateway)
    }

    /// Resolve the Account Device shape of this Event, if any; no role authority is inferred.
    ///
    /// Returns `Ok(None)` for Service, Agent and other non-device signers. A
    /// missing producer proof or an `ak:device:` fragment that is not a
    /// canonical device id is a `schema_violation`.
    pub fn account_device_producer(&self) -> Result<Option<AccountDeviceProducer>> {
        let proof = self
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "Event must carry producer_proof".to_owned(),
            })?;
        let Some(account_id) = self.actual_signer().as_account_id() else {
            return Ok(None);
        };
        let Some((_, fragment)) = proof.verification_method.as_str().split_once('#') else {
            return Ok(None);
        };
        if !fragment.starts_with(ACCOUNT_DEVICE_METHOD_FRAGMENT_PREFIX) {
            return Ok(None);
        }
        let device_id = arkret_identifiers::DeviceId::new(fragment.to_owned()).map_err(|_| {
            WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "producer proof device fragment is not a canonical device id".to_owned(),
            }
        })?;
        Ok(Some(AccountDeviceProducer {
            account_id: account_id.clone(),
            device_id,
        }))
    }

    /// Key-free producer-proof self-consistency (`federation.md` §3, item 1 of
    /// the non-governance receiver rule).
    ///
    /// Checks, without resolving any signing key:
    ///
    /// 1. `producer_proof.event_digest` equals the digest of the exact canonical Event bytes under
    ///    the trusted Realm `digest_suite` (`signature_invalid`);
    /// 2. the bare DID of `verification_method`, projected through the registered method adapter,
    ///    equals the principal of the actual signer — `executed_by` when present, else `actor_id`
    ///    (`signature_invalid`);
    /// 3. an `ak:device:` fragment on an Account signer is exactly a complete canonical `device_id`
    ///    (`signature_invalid`).
    ///
    /// A missing proof or a method without a DID URL fragment is a
    /// `schema_violation`. Returns the Account Device producer shape when there is one,
    /// so a receiver hosting that Account can still verify the key against its
    /// own device authorization. Events admitted through the
    /// `registration_anchor` variant are out of scope: their closed verifier
    /// owns the method binding. Pinned by
    /// `ak.vector.federation.non_governance_receiver_trusts_governance_commit.v1`.
    pub fn verify_producer_proof_self_consistency(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<Option<AccountDeviceProducer>> {
        let rejected = |code, message: &str| WireError::ProtocolCode {
            code,
            message: message.to_owned(),
        };
        let proof = self.producer_proof.as_ref().ok_or_else(|| {
            rejected(
                crate::ErrorCode::SchemaViolation,
                "Event must carry producer_proof",
            )
        })?;
        let _ = self.event_digest_with_digest_suite(digest_suite)?;
        proof.validate()?;
        let (controller, fragment) = proof
            .verification_method
            .as_str()
            .split_once('#')
            .filter(|(_, fragment)| !fragment.is_empty())
            .and_then(|(did, fragment)| Some((Did::new(did.to_owned()).ok()?, fragment)))
            .ok_or_else(|| {
                rejected(
                    crate::ErrorCode::SchemaViolation,
                    "producer proof verification_method is not a DID URL with a fragment",
                )
            })?;
        let signer = self.actual_signer();
        if signer.signing_principal_id().is_none()
            || project_did_to_core_id(&controller).ok().as_ref() != signer.signing_principal_id()
        {
            return Err(rejected(
                crate::ErrorCode::SignatureInvalid,
                "producer proof verification_method is not controlled by the actual signer",
            ));
        }
        if signer.as_account_id().is_some()
            && fragment.starts_with(ACCOUNT_DEVICE_METHOD_FRAGMENT_PREFIX)
            && arkret_identifiers::DeviceId::new(fragment.to_owned()).is_err()
        {
            return Err(rejected(
                crate::ErrorCode::SignatureInvalid,
                "producer proof device fragment is not a complete device_id",
            ));
        }
        self.account_device_producer()
    }
}

impl Event {
    pub const SCHEMA: &'static str = SchemaId::EVENT_V1;
    /// Deserialize an inbound Event Envelope after canonical JSON ingress
    /// checks (NFC strings, duplicate keys, number profile).
    pub fn from_canonical_json_slice(bytes: &[u8]) -> Result<Self> {
        Ok(canonical::from_canonical_json_slice(bytes)?)
    }

    /// Reconstruct the Event represented by canonical digest-payload
    /// bytes returned by a protocol prepare operation.
    ///
    /// Prepare drafts intentionally omit fields outside the producer-signed
    /// transcript. This constructor is the only SDK path that restores those
    /// fields before a caller attaches the producer proof, so downstream clients never need
    /// to patch JSON objects themselves.
    pub fn from_digest_payload_bytes(
        bytes: &[u8],
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<Self> {
        let mut value: Value = serde_json::from_slice(bytes)?;
        let object = value.as_object_mut().ok_or_else(|| {
            WireError::Protocol("Event digest payload must be a JSON object".to_owned())
        })?;
        for forbidden in ["event_id", "producer_proof"] {
            if object.contains_key(forbidden) {
                return Err(WireError::Protocol(format!(
                    "Event digest payload must omit {forbidden}"
                )));
            }
        }
        // `event_id` is not in the preimage either — section 4.0 derives it
        // *from* this digest — so it cannot be read off these bytes. Reconstruct
        // it the only way there is: seed the parse with a placeholder, then
        // stamp the derived value. This is what makes the round-trip total.
        object.insert(
            "event_id".to_owned(),
            Value::String(PLACEHOLDER_EVENT_ID.to_owned()),
        );
        let mut event: Self = serde_json::from_value(value)?;
        event.event_id = event.derive_event_id_with_digest_suite(digest_suite)?;
        let canonical = arkret_canonical::canonical_json_bytes(&event.digest_payload()?)?;
        if canonical != bytes {
            return Err(WireError::Protocol(
                "Event digest payload bytes are not canonical".to_owned(),
            ));
        }
        Ok(event)
    }

    pub fn digest_payload(&self) -> Result<Value> {
        event_digest_preimage(&serde_json::to_value(self)?)
    }

    /// Refresh the content-bound Event id after authoring has finished.
    ///
    /// Producers call this after the closed business payload and optional
    /// semantic references are final. Authority ordering is not part of an
    /// Event and is assigned later by the current governance Station.
    /// Refresh the content-bound identity under the trusted Realm digest suite.
    pub fn refresh_content_bound_identity_with_digest_suite(
        &mut self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.event_id = self.derive_event_id_with_digest_suite(digest_suite)?;
        Ok(())
    }

    /// Derive this Event's `event_id` under the fixed v1 content-address suite.
    pub fn derive_event_id_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<EventId> {
        let digest = self.event_digest_with_digest_suite(digest_suite)?;
        let hex = digest
            .split_once(':')
            .map(|(_, rest)| rest)
            .ok_or_else(|| {
                WireError::Protocol("event digest must carry a suite prefix".to_owned())
            })?;
        if hex.len() != 64 {
            return Err(WireError::Protocol(
                "Event ID format requires a 32-octet event digest".to_owned(),
            ));
        }
        let octets = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<std::result::Result<Vec<u8>, _>>()
            .map_err(|_| WireError::Protocol("event digest is not lowercase hex".to_owned()))?;
        let digest_bytes: [u8; 32] = octets.try_into().map_err(|_| {
            WireError::Protocol("Event ID format requires a 32-octet event digest".to_owned())
        })?;
        Ok(EventId::from_digest(digest_suite, digest_bytes))
    }

    /// Re-derive the id under the trusted Realm digest suite and compare it with
    /// the carried value.
    ///
    /// `encoding.md` §6 makes the *order* a security property: a receiver MUST
    /// run this before using `event_id` for deduplication, indexing, routing,
    /// idempotency or authorization. Skipping it lets a caller-chosen identity
    /// enter those paths without proving its complete digest binding.
    pub fn verify_event_id_matches_content_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        let derived = self.derive_event_id_with_digest_suite(digest_suite)?;
        if derived == self.event_id {
            Ok(())
        } else {
            Err(WireError::Protocol(
                "event_id_digest_mismatch: carried event_id does not equal the value re-derived                  from this Event's own canonical content"
                    .to_owned(),
            ))
        }
    }

    /// Compute the Event digest with the fixed v1 content-address suite.
    ///
    /// The caller supplies the selected suite, which must be SHA-256 for an
    /// Event even when other digest domains support another active suite.
    pub fn event_digest_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<String> {
        if digest_suite != arkret_canonical::DigestSuite::Sha256 {
            return Err(WireError::Protocol(
                "unsupported_digest_algorithm: Event digest suite must be sha256".to_owned(),
            ));
        }
        let bytes = canonical::canonical_json_bytes(&self.digest_payload()?)?;
        Ok(canonical::digest(digest_suite, &bytes))
    }

    /// Structural (payload-agnostic) submit gate.
    ///
    /// Covers every wire-level check that does not need a schema registry:
    /// applet provenance invariants, proof
    /// presence and scope/provenance invariants.
    /// It deliberately does NOT run event-payload schema validation — the
    /// submit gate for callers is `arkret_event_draft::validate_event_for_submit`,
    /// which layers registry-backed schema validation on top of this check.
    /// Keeping schema validation out of this crate (and out of the
    /// deserialization path) is what prevents an arkret-schema dependency
    /// cycle; do not reintroduce it here.
    pub fn validate_for_submit_structural(&self) -> Result<()> {
        self.validate_structural()?;
        validate_event_envelope_byte_len(canonical::canonical_json_bytes(self)?.len())
    }

    /// Validate the wire-level shape of a federated Event.
    ///
    /// Federation preserves the same sole producer proof. Receiver-local
    /// admission receipts are transport state and never mutate Event bytes.
    pub fn validate_for_federation_structural(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.validate_for_submit_structural()?;
        self.validate_proof_bindings_with_digest_suite(digest_suite)
    }

    /// Shape of an already-accepted Event carried as evidence rather than as a
    /// submission, without the admission-binding digest step.
    ///
    /// The container-level pass owns the exact single producer-proof shape;
    /// recomputing its binding digest belongs to the next verification step.
    pub fn validate_for_accepted_structural(&self) -> Result<()> {
        self.validate_structural()
    }

    /// Validate an original Event carried by one of the five Contact source
    /// receipts. This is only a structural gate: callers must first authenticate
    /// the source projection and must independently verify the producer JWS with
    /// its exact projected key. It grants no generic Event admission exception.
    pub fn validate_for_contact_history_structural(&self) -> Result<()> {
        if !matches!(
            self.kind,
            EventKind::ContactRequested
                | EventKind::ContactAccepted
                | EventKind::ContactRejected
                | EventKind::ContactScopeUpdate
                | EventKind::ContactTombstone
        ) {
            return Err(WireError::Protocol(
                "Contact source projection requires an original Contact Event".into(),
            ));
        }
        self.validate_structural()
    }

    /// Local wire shape only. This does not classify a subject as Org or
    /// verify authority, producer signatures, current evidence or the schema.
    fn validate_principal_control_genesis_shape(&self) -> Result<()> {
        if self.kind == EventKind::RealmCreate
            && self
                .payload
                .get("object")
                .and_then(|object| object.get("purpose"))
                .and_then(Value::as_str)
                == Some("principal_control")
        {
            let descriptor = self
                .payload
                .get("object")
                .and_then(|object| object.get("founding_device_descriptor"));
            let valid = match (self.executed_by.is_some(), self.authorization_ref.is_some()) {
                (false, false) => descriptor.is_some_and(Value::is_object),
                (true, true) => descriptor.is_none(),
                _ => false,
            };
            if !valid {
                return Err(WireError::Protocol(
                    "principal_control genesis requires a descriptor only for the Human unit and a complete descriptor-free executor pair for Organization".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn realm_id(&self) -> Option<RealmId> {
        match self.scope_ref {
            ScopeRef::RealmGenesis if self.kind == EventKind::RealmCreate => {
                Some(derive_genesis_realm_id(&self.event_id))
            }
            _ => self.scope_ref.realm_id().cloned(),
        }
    }

    pub fn require_realm_id(&self) -> Result<RealmId> {
        self.realm_id()
            .ok_or_else(|| WireError::Protocol("expected a Realm Event".into()))
    }

    pub fn stream_ref(&self) -> Result<crate::StreamRef> {
        self.validate_genesis_scope()?;
        crate::StreamRef::from_scope(&self.scope_ref, self.realm_id())
    }

    fn validate_genesis_scope(&self) -> Result<()> {
        if let ScopeRef::Call { parent_scope, .. } = &self.scope_ref {
            parent_scope.validate_chat()?;
            if !matches!(self.kind, EventKind::MlsGenesis | EventKind::MlsCommit) {
                return Err(WireError::Protocol(
                    "Call scope requires an MLS handshake Event".into(),
                ));
            }
        }
        if (self.kind == EventKind::RealmCreate) != (self.scope_ref == ScopeRef::RealmGenesis) {
            return Err(WireError::Protocol(
                "creation kind and genesis scope must agree".into(),
            ));
        }
        Ok(())
    }

    /// Validate the kind and its scope before deriving a content identity.
    pub fn validate_payload_scope(&self) -> Result<()> {
        self.validate_genesis_scope()?;
        if matches!(
            self.kind,
            EventKind::MessageCreate | EventKind::MessageRevise
        ) && self
            .payload
            .get("metadata")
            .is_some_and(|metadata| metadata.get("sidecar_exchange_binding").is_some())
            && (!matches!(self.scope_ref, ScopeRef::Realm { .. })
                || !self.payload.contains_key("content")
                || self.payload.contains_key("encrypted_content")
                || self.payload.contains_key("encrypted_metadata"))
        {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message:
                    "An exchange binding in message metadata requires a plaintext Sidecar message"
                        .into(),
            });
        }
        if matches!(
            self.kind,
            EventKind::CallCreate | EventKind::CallState | EventKind::CallRecordingStart
        ) && !matches!(self.scope_ref, ScopeRef::Realm { .. })
        {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "Call requires an ordinary Realm scope".into(),
            });
        }
        Ok(())
    }

    fn validate_structural(&self) -> Result<()> {
        self.validate_payload_scope()?;
        if self.kind == EventKind::RealmCreate {
            self.validate_principal_control_genesis_shape()?;
        }
        validate_semantic_ref_count(self.semantic_refs.len())?;
        self.validate_applet_provenance_invariants()
            .map_err(WireError::Protocol)?;
        if self.kind == EventKind::CallRecordingStart {
            let service = self
                .payload
                .get("capture_producer")
                .and_then(|v| v["kind"].as_str())
                == Some("media_service");
            if (service
                && (self.authorization_ref.is_none() || self.scope_ref.as_realm_scope().is_none()))
                || (!service
                    && (!matches!(self.actor_id, ActorId::Account { .. })
                        || self.executed_by.is_some()))
            {
                return Err(WireError::Protocol(
                    "invalid capture producer authority".into(),
                ));
            }
        }
        let Some(producer) = self.producer_proof.as_ref() else {
            return Err(WireError::Protocol(
                "Event must carry producer_proof".to_owned(),
            ));
        };
        producer.validate()?;
        Ok(())
    }

    /// Enforce the signed-Applet-provenance invariants from
    /// `event-envelope.schema.json`: Applet business writes cite their grant;
    /// the closed Realm control and recovery branches use independent authority.
    fn validate_applet_provenance_invariants(&self) -> std::result::Result<(), String> {
        if self
            .executed_by
            .as_ref()
            .is_some_and(|actor| actor.as_realm_ghost_id().is_some())
        {
            return Err("keyless Ghost cannot execute an Event".to_owned());
        }
        if self.actor_id.as_realm_ghost_id().is_some() && self.ghost_gateway().is_none() {
            return Err("Ghost business requires a same-Realm gateway, Applet, authorization and signed channel".to_owned());
        }
        if self.external_ref.is_some() && self.applet_id.is_none() {
            return Err(
                "event external_ref requires a signed applet_id (event-envelope allOf)".to_owned(),
            );
        }
        if self.kind == EventKind::StrandCreate
            && let Some(source) = &self.external_ref
        {
            let field = |name: &str| source.get(name).and_then(Value::as_str);
            if source.len() != 3
                || !field("protocol").is_some_and(valid_ghost_protocol)
                || !["instance_id", "location_id"].iter().all(|name| {
                    field(name).is_some_and(|value| {
                        crate::validate_bounded_non_typed_identifier(value, 256).is_ok()
                    })
                })
            {
                return Err(
                    "Portal Strand requires exactly protocol, instance_id and location_id".into(),
                );
            }
        }
        let native_backup_series = self.kind == EventKind::KeyBackupActiveSeries
            && self
                .payload
                .get("actor_id")
                .and_then(|actor| actor.get("kind"))
                .and_then(Value::as_str)
                == Some("realm");
        if native_backup_series
            && (!matches!(self.actor_id, ActorId::Service { .. })
                || !matches!(self.scope_ref, ScopeRef::RealmControl { .. })
                || self.applet_id.is_none()
                || self.authorization_ref.is_some()
                || self.executed_by.is_some())
        {
            return Err("native backup series requires an original Service Applet realm_control Event without business delegation".into());
        }
        let private_control = matches!(self.scope_ref, ScopeRef::RealmControl { .. })
            && ((self.actor_id.as_realm_actor_id().is_some()
                && matches!(
                    self.kind,
                    EventKind::RealmActorControlUpdate
                        | EventKind::RealmActorStatusSet
                        | EventKind::RealmActorDevicesReset
                        | EventKind::RealmActorManagerChange
                        | EventKind::DeviceAuthorize
                        | EventKind::DeviceRevoke
                        | EventKind::ProfileCreate
                        | EventKind::ProfileUpdate
                ))
                || (matches!(self.actor_id, ActorId::Service { .. })
                    && (matches!(
                        self.kind,
                        EventKind::RealmActorRecoveryBegin | EventKind::RealmActorControlReset
                    ) || native_backup_series)));
        if self.applet_id.is_some() && private_control {
            if self.authorization_ref.is_some() || self.executed_by.is_some() {
                return Err("Realm control and recovery Events forbid business authorization_ref and executed_by".into());
            }
        } else if self.applet_id.is_some() && self.authorization_ref.is_none() {
            return Err(
                "event applet_id requires authorization_ref (event-envelope allOf)".to_owned(),
            );
        }
        Ok(())
    }

    /// Validate proof bindings with the trusted Realm digest suite.
    pub fn validate_proof_bindings_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        let _expected_hash = Hash::new(self.event_digest_with_digest_suite(digest_suite)?)?;
        let proof = self
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("Event must carry producer_proof".to_owned()))?;
        proof.validate()?;
        Ok(())
    }

    pub fn validate_proof_bindings_with_context_and_digest_suite(
        &self,
        domain: Option<String>,
        audience: Option<Audience>,
        requirements: ProofBindingRequirements,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        let expected_hash = Hash::new(self.event_digest_with_digest_suite(digest_suite)?)?;
        let proof = self
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("Event must carry producer_proof".to_owned()))?;
        let expected = SignatureBindingPayload {
            payload_digest: expected_hash,
            actor_id: self.actor_id.clone(),
            verification_method: proof.verification_method.clone(),
            created_at: proof.created_at,
            domain,
            audience,
        };
        proof.validate_binding_with_requirements(&expected, requirements)?;
        Ok(())
    }

    /// Construct an Event in the given signed security scope.
    ///
    /// `realm_id` is taken from `scope_ref` so the envelope cannot be built
    /// with a Realm that disagrees with its own signed scope.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new(
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
    ) -> Result<Self> {
        Self::new_at(kind, scope_ref, actor_id, payload, Timestamp::now())
    }

    /// Construct an Event at a caller-supplied instant.
    ///
    /// The instant is truncated to the fixed millisecond precision required by
    /// the Event wire profile before it is stored on the typed envelope. This
    /// is the deterministic authoring entry point for callers that need an
    /// object timestamp and its containing Event to share one exact instant.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_at(
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
        created_at: Timestamp,
    ) -> Result<Self> {
        Self::new_with_derived_id_at(kind, scope_ref, actor_id, payload, created_at)
    }

    /// Construct an Event whose `event_id` is derived from its own content.
    ///
    /// This is the only authoring entry point for ordinary Events: the id is
    /// not a caller choice (`encoding.md` §4.0). It builds the envelope with a
    /// placeholder id, computes the digest over the preimage — which excludes
    /// `event_id` — and then stamps the derived id.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_with_derived_id_at(
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
        created_at: Timestamp,
    ) -> Result<Self> {
        // The placeholder never enters the digest preimage, so any valid id
        // works here; it is overwritten before the Event is observable.
        let placeholder = EventId::new(PLACEHOLDER_EVENT_ID)
            .expect("placeholder id is a canonical content-bound shape");
        let mut event =
            Self::new_unstamped_at(placeholder, kind, scope_ref, actor_id, payload, created_at)?;
        event.event_id =
            event.derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?;
        Ok(event)
    }

    /// Internal first pass used only while deriving the content-bound id.
    /// No public API may expose an Event with this placeholder identity.
    #[cfg(any(test, feature = "test-support"))]
    fn new_unstamped_at(
        event_id: EventId,
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
        created_at: Timestamp,
    ) -> Result<Self> {
        let Value::Object(payload) = payload else {
            return Err(WireError::Protocol(
                "event payload must be a JSON object".to_owned(),
            ));
        };
        let kind = EventKind::from_wire(&kind.into());
        let event = Self {
            event_id,
            kind,
            scope_ref,
            actor_id,
            created_at: canonical::normalize_timestamp_canonical(created_at),
            semantic_refs: Vec::new(),
            payload: payload.into_iter().collect(),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            producer_proof: None,
        };
        event.validate_payload_scope()?;
        Ok(event)
    }
}

#[cfg(test)]
mod event_wire_surface_tests {
    //! Guard the compact producer Event surface. Authority ordering lives in
    //! `StreamCommit`, independently for Realm and Sidecar streams.

    use serde_json::json;

    use super::*;
    use crate::{AccountId, DidUrl, ProducerEventProof};

    fn realm() -> RealmId {
        RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x65; 32],
        ))
    }

    fn realm_scope() -> ScopeRef {
        ScopeRef::Realm { realm_id: realm() }
    }

    fn alice() -> ActorId {
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkfixturestation").unwrap(),
        ))
    }

    fn producer_proof() -> ProducerEventProof {
        ProducerEventProof {
            verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
            created_at: "2026-04-26T00:00:00.000Z".parse().unwrap(),
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: Some("a..b".to_owned()),
        }
    }

    fn base_event() -> Event {
        Event::new_at(
            "ak.message.create",
            realm_scope(),
            alice(),
            json!({"body": "hello"}),
            "2026-04-26T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap()
    }

    const SHA256: arkret_canonical::DigestSuite = arkret_canonical::DigestSuite::Sha256;

    #[test]
    fn ghost_event_requires_a_same_realm_gateway_and_binds_its_key() {
        let mut event = base_event();
        event.actor_id = ActorId::ghost(crate::RealmGhostId::from_creation(
            realm(),
            &EventId::from_digest(SHA256, [18; 32]),
        ));
        assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
        event.executed_by = Some(ActorId::realm(
            crate::RealmActorId::new(
                realm(),
                DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            )
            .unwrap(),
        ));
        event.applet_id =
            Some(AppletId::new("ak:applet:01904100-0000-7000-8000-cccccccccccc").unwrap());
        event.authorization_ref = Some(
            AuthorizationRef::new("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
        );
        event.external_ref = Some(
            [
                ("protocol".into(), json!("slack")),
                ("instance_id".into(), json!("T123")),
                ("location_id".into(), json!("C123")),
            ]
            .into_iter()
            .collect(),
        );
        let signed = with_consistent_proof(event, "did:webvh:z6mkfixture:gateway.example#key-1");
        let decoded: Event =
            serde_json::from_value(serde_json::to_value(&signed).unwrap()).unwrap();
        assert!(decoded.actor_id.signing_principal_id().is_none());
        assert_eq!(decoded.ghost_gateway(), Some(decoded.actual_signer()));
        assert!(
            decoded
                .verify_producer_proof_self_consistency(SHA256)
                .is_ok()
        );
        let mut wrong = decoded.clone();
        wrong.executed_by = Some(ActorId::service(
            DidCoreId::new("ak:did_core:web:gateway.example").unwrap(),
        ));
        assert!(serde_json::from_value::<Event>(serde_json::to_value(&wrong).unwrap()).is_err());
    }

    #[test]
    fn call_event_scope_is_closed_in_wire_and_authoring() {
        let mut base = base_event();
        let sidecar_realm = ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(SHA256, [0x31; 32])),
        };
        for kind in [
            EventKind::CallCreate,
            EventKind::CallState,
            EventKind::CallRecordingStart,
        ] {
            base.kind = kind;
            base.scope_ref = realm_scope();
            let value = serde_json::to_value(&base).unwrap();
            let _: Event = serde_json::from_value(value).unwrap();
            let mut private = base.clone();
            private.scope_ref = sidecar_realm.clone();
            serde_json::from_value::<Event>(serde_json::to_value(&private).unwrap()).unwrap();
            for rejected in [
                ScopeRef::RealmGenesis,
                ScopeRef::RealmControl { realm_id: realm() },
            ] {
                let mut wrong = base.clone();
                wrong.scope_ref = rejected;
                let value = serde_json::to_value(&wrong).unwrap();
                assert!(serde_json::from_value::<Event>(value).is_err());
                assert_eq!(
                    wrong
                        .validate_for_submit_structural()
                        .unwrap_err()
                        .error_code(),
                    Some(crate::ErrorCode::SchemaViolation)
                );
                assert!(crate::AuthoredEvent::finalize_with_digest_suite(wrong, SHA256).is_err());
            }
        }
        base.kind = EventKind::MessageCreate;
        base.scope_ref = sidecar_realm;
        let _: Event = serde_json::from_value(serde_json::to_value(&base).unwrap()).unwrap();
    }

    fn with_consistent_proof(mut event: Event, verification_method: &str) -> Event {
        let mut proof = producer_proof();
        proof.verification_method = DidUrl::new(verification_method).unwrap();
        event.producer_proof = Some(proof);
        event
    }

    fn self_consistency_code(event: &Event) -> crate::ErrorCode {
        event
            .verify_producer_proof_self_consistency(SHA256)
            .unwrap_err()
            .error_code()
            .expect("self-consistency failures carry an active error code")
    }

    const DEVICE: &str = "ak:device:0196419b-0000-7000-8000-000000000001";

    #[test]
    fn agent_participation_submit_binds_private_outcome_and_revision() {
        use crate::{ActorPrivateEventSubmitRequestBody, ActorPrivateEventSubmitResponseBody};
        let event = Event::new_at(
            "ak.agent.participation.set",
            realm_scope(),
            alice(),
            json!({
                "agent_id": "ak:did_core:web:agent.example",
                "target_scope": {"kind":"realm", "realm_id":realm()},
                "selection": {
                    "message_creation_allowed": true,
                    "reaction_addition_allowed": false,
                    "reaction_removal_allowed": false,
                    "third_party_mention_delivery_allowed": true,
                    "acting_on_behalf_allowed": false
                },
                "expected_server_revision": "7"
            }),
            "2026-04-26T00:00:00.000Z".parse().unwrap(),
        )
        .unwrap();
        let request = ActorPrivateEventSubmitRequestBody::new(with_consistent_proof(
            event,
            &format!("did:webvh:z6mkfixture:alice.example#{DEVICE}"),
        ));
        let request: ActorPrivateEventSubmitRequestBody =
            serde_json::from_value(serde_json::to_value(request).unwrap()).unwrap();
        request.validate().unwrap();
        let outcome = json!({
            "event_kind": "ak.agent.participation.set",
            "accepted_event_id": request.event.event_id,
            "revision": "8"
        });
        let response: ActorPrivateEventSubmitResponseBody =
            serde_json::from_value(outcome.clone()).unwrap();
        response.validate_for_request(&request).unwrap();
        assert_eq!(serde_json::to_value(&response).unwrap(), outcome);
        for malformed in [
            json!(7),
            json!("07"),
            json!("8"),
            json!("9223372036854775807"),
        ] {
            let mut changed = request.clone();
            changed
                .event
                .payload
                .insert("expected_server_revision".into(), malformed);
            assert!(response.validate_for_request(&changed).is_err());
        }
        let mut numeric = outcome;
        numeric["revision"] = json!(8);
        assert!(serde_json::from_value::<ActorPrivateEventSubmitResponseBody>(numeric).is_err());
    }

    #[test]
    fn self_consistent_account_key_proof_has_no_device_producer() {
        let event =
            with_consistent_proof(base_event(), "did:webvh:z6mkfixture:alice.example#key-1");
        assert_eq!(
            event
                .verify_producer_proof_self_consistency(SHA256)
                .unwrap(),
            None
        );
    }

    #[test]
    fn self_consistent_human_device_proof_returns_the_exact_device() {
        let event = with_consistent_proof(
            base_event(),
            &format!("did:webvh:z6mkfixture:alice.example#{DEVICE}"),
        );
        let producer = event
            .verify_producer_proof_self_consistency(SHA256)
            .unwrap()
            .expect("an ak:device: fragment on an Account signer is a human-device producer");
        assert_eq!(producer.device_id.as_str(), DEVICE);
        assert_eq!(Some(&producer.account_id), event.actor_id.as_account_id());
    }

    #[test]
    fn self_consistency_binds_the_executor_not_the_actor() {
        let service = ActorId::service(DidCoreId::new("ak:did_core:web:svc.example").unwrap());
        let mut event = base_event();
        event.executed_by = Some(service);
        let executed = with_consistent_proof(event.clone(), "did:web:svc.example#key-1");
        assert_eq!(
            executed
                .verify_producer_proof_self_consistency(SHA256)
                .unwrap(),
            None
        );

        let actor_signed =
            with_consistent_proof(event, "did:webvh:z6mkfixture:alice.example#key-1");
        assert_eq!(
            self_consistency_code(&actor_signed),
            crate::ErrorCode::SignatureInvalid
        );
    }

    #[test]
    fn self_consistency_rejects_malformed_proof_carrier() {
        let mut event =
            with_consistent_proof(base_event(), "did:webvh:z6mkfixture:alice.example#key-1");
        event.producer_proof.as_mut().unwrap().jws = Some("not-a-detached-jws".to_owned());
        assert!(
            event
                .verify_producer_proof_self_consistency(SHA256)
                .is_err()
        );
    }

    #[test]
    fn self_consistency_rejects_a_method_of_another_principal() {
        for method in [
            "did:webvh:z6mkother:mallory.example#key-1",
            "did:web:alice.example#key-1",
            "did:example:alice#key-1",
        ] {
            let event = with_consistent_proof(base_event(), method);
            assert_eq!(
                self_consistency_code(&event),
                crate::ErrorCode::SignatureInvalid,
                "{method}"
            );
        }
    }

    #[test]
    fn self_consistency_rejects_a_malformed_device_fragment() {
        let event = with_consistent_proof(
            base_event(),
            "did:webvh:z6mkfixture:alice.example#ak:device:dev_alice_1",
        );
        assert_eq!(
            self_consistency_code(&event),
            crate::ErrorCode::SignatureInvalid
        );
    }

    #[test]
    fn self_consistency_requires_a_producer_proof() {
        assert_eq!(
            self_consistency_code(&base_event()),
            crate::ErrorCode::SchemaViolation
        );
    }

    #[test]
    fn event_digest_rejects_blob_only_suite() {
        let event = base_event();
        let error = event
            .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Blake3)
            .unwrap_err();
        assert!(error.to_string().contains("unsupported_digest_algorithm"));
    }

    #[test]
    fn digest_payload_round_trips_without_producer_proof() {
        let event = base_event();
        let bytes = canonical::canonical_json_bytes(&event.digest_payload().unwrap()).unwrap();
        let reconstructed =
            Event::from_digest_payload_bytes(&bytes, arkret_canonical::DigestSuite::Sha256)
                .unwrap();

        assert_eq!(reconstructed, event);
        assert!(reconstructed.producer_proof.is_none());
    }

    #[test]
    fn digest_payload_rejects_producer_proof_and_noncanonical_json() {
        let mut with_producer_proof = base_event().digest_payload().unwrap();
        with_producer_proof["producer_proof"] = json!({});
        let bytes = canonical::canonical_json_bytes(&with_producer_proof).unwrap();
        assert!(
            Event::from_digest_payload_bytes(&bytes, arkret_canonical::DigestSuite::Sha256)
                .is_err()
        );

        let canonical =
            canonical::canonical_json_bytes(&base_event().digest_payload().unwrap()).unwrap();
        let mut spaced = b" ".to_vec();
        spaced.extend_from_slice(&canonical);
        assert!(
            Event::from_digest_payload_bytes(&spaced, arkret_canonical::DigestSuite::Sha256)
                .is_err()
        );
    }

    #[test]
    fn legacy_proofs_array_is_rejected() {
        let mut value = serde_json::to_value(base_event()).unwrap();
        value["proofs"] = json!([producer_proof()]);
        let error = serde_json::from_value::<Event>(value)
            .expect_err("legacy Event proofs array must be rejected");
        assert!(error.to_string().contains("proofs"), "{error}");
    }

    #[test]
    fn event_new_at_normalizes_and_binds_the_timestamp() {
        let event = Event::new_at(
            "ak.message.create",
            realm_scope(),
            alice(),
            json!({"body": "hello"}),
            "2026-06-03T12:34:56.987654Z".parse().unwrap(),
        )
        .unwrap();

        assert_eq!(
            event.created_at,
            "2026-06-03T12:34:56.987Z".parse::<Timestamp>().unwrap()
        );
        event
            .verify_event_id_matches_content_with_digest_suite(
                arkret_canonical::DigestSuite::Sha256,
            )
            .unwrap();
    }

    #[test]
    fn refs_are_optional_but_explicit_empty_is_rejected() {
        let value = serde_json::to_value(base_event()).unwrap();
        assert!(value.get("semantic_refs").is_none());

        let mut invalid = value;
        invalid["semantic_refs"] = json!([]);
        let err = serde_json::from_value::<Event>(invalid).unwrap_err();
        assert!(
            err.to_string().contains("must be omitted when empty"),
            "{err}"
        );
    }

    #[test]
    fn signed_scope_ref_is_covered_by_event_identity() {
        let event = base_event();
        let baseline = event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        let mut rescoped = event;
        rescoped.scope_ref = ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x1c; 32],
            )),
        };
        assert_ne!(
            baseline,
            rescoped
                .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
                .unwrap()
        );
    }

    #[test]
    fn submit_budget_measures_the_complete_producer_signed_event() {
        let mut event = base_event();
        event.producer_proof = Some(producer_proof());
        event.payload.insert("body".into(), json!(""));
        let available =
            MAX_EVENT_ENVELOPE_BYTES - canonical::canonical_json_bytes(&event).unwrap().len();
        event
            .payload
            .insert("body".into(), json!("a".repeat(available)));
        event.validate_for_submit_structural().unwrap();
        event
            .payload
            .insert("body".into(), json!("a".repeat(available + 1)));
        let error = event.validate_for_submit_structural().unwrap_err();
        assert_eq!(error.error_code(), Some(crate::ErrorCode::PayloadTooLarge));
    }

    #[test]
    fn structural_validation_requires_producer_proof() {
        let mut event = base_event();
        assert!(event.validate_for_submit_structural().is_err());
        event.producer_proof = Some(producer_proof());
        event.validate_for_submit_structural().unwrap();
    }

    #[test]
    fn realm_control_authority_does_not_become_a_business_grant_bypass() {
        let mut event = base_event();
        event.applet_id =
            Some(AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap());
        event.actor_id = ActorId::realm(
            crate::RealmActorId::new(
                event.require_realm_id().unwrap(),
                event.actor_id.signing_principal_id().unwrap().clone(),
            )
            .unwrap(),
        );
        event.scope_ref = ScopeRef::RealmControl {
            realm_id: event.require_realm_id().unwrap(),
        };
        for kind in [
            EventKind::DeviceAuthorize,
            EventKind::DeviceRevoke,
            EventKind::ProfileCreate,
            EventKind::ProfileUpdate,
            EventKind::RealmActorControlUpdate,
            EventKind::RealmActorStatusSet,
            EventKind::RealmActorDevicesReset,
            EventKind::RealmActorManagerChange,
        ] {
            event.kind = kind;
            serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).unwrap();
        }
        let control = event.clone();
        event.kind = EventKind::MessageCreate;
        assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
        event = control.clone();
        event.scope_ref = ScopeRef::Realm {
            realm_id: event.require_realm_id().unwrap(),
        };
        assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
        event = control.clone();
        event.actor_id = base_event().actor_id;
        assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
        event = control;
        event.actor_id = ActorId::service(event.actor_id.signing_principal_id().unwrap().clone());
        for kind in [
            EventKind::RealmActorRecoveryBegin,
            EventKind::RealmActorControlReset,
        ] {
            event.kind = kind;
            serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).unwrap();
        }
        let mut delegated = event.clone();
        delegated.executed_by = Some(event.actor_id.clone());
        assert!(
            serde_json::from_value::<Event>(serde_json::to_value(&delegated).unwrap()).is_err()
        );
        event.authorization_ref = Some(
            AuthorizationRef::new("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
        );
        assert!(serde_json::from_value::<Event>(serde_json::to_value(&event).unwrap()).is_err());
    }

    #[test]
    fn native_backup_series_service_exception_has_exact_envelope_and_subject_bounds() {
        let mut event = base_event();
        let subject = ActorId::realm(
            crate::RealmActorId::new(
                event.require_realm_id().unwrap(),
                event.actor_id.signing_principal_id().unwrap().clone(),
            )
            .unwrap(),
        );
        event.kind = EventKind::KeyBackupActiveSeries;
        event.actor_id = ActorId::service(subject.signing_principal_id().unwrap().clone());
        event.scope_ref = ScopeRef::RealmControl {
            realm_id: event.require_realm_id().unwrap(),
        };
        event.applet_id =
            Some(AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap());
        event.payload = BTreeMap::from([(
            "actor_id".to_owned(),
            serde_json::to_value(subject).unwrap(),
        )]);
        let baseline = serde_json::to_value(&event).unwrap();
        serde_json::from_value::<Event>(baseline.clone()).unwrap();
        let mut wrong_subject = baseline.clone();
        wrong_subject["payload"]["actor_id"] = serde_json::to_value(base_event().actor_id).unwrap();
        assert!(serde_json::from_value::<Event>(wrong_subject).is_err());
        let mut wrong_signer = baseline.clone();
        wrong_signer["actor_id"] = serde_json::to_value(base_event().actor_id).unwrap();
        assert!(serde_json::from_value::<Event>(wrong_signer).is_err());
        let mut business_scope = baseline.clone();
        business_scope["scope_ref"] =
            json!({"kind":"realm","realm_id":event.require_realm_id().unwrap()});
        assert!(serde_json::from_value::<Event>(business_scope).is_err());
        let mut no_applet = baseline.clone();
        no_applet.as_object_mut().unwrap().remove("applet_id");
        assert!(serde_json::from_value::<Event>(no_applet).is_err());
        let mut delegated = baseline.clone();
        delegated["executed_by"] = serde_json::to_value(base_event().actor_id).unwrap();
        assert!(serde_json::from_value::<Event>(delegated).is_err());
        let mut grant = baseline;
        grant["authorization_ref"] = json!("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM");
        assert!(serde_json::from_value::<Event>(grant).is_err());
    }

    #[test]
    fn applet_provenance_round_trips_and_is_digest_bound() {
        let mut event = base_event();
        event.applet_id =
            Some(AppletId::new("ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb").unwrap());
        event.authorization_ref = Some(
            AuthorizationRef::new("ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM").unwrap(),
        );
        event.external_ref = Some(BTreeMap::from([
            ("protocol".to_owned(), json!("slack")),
            ("external_id".to_owned(), json!("1234567890.0001")),
        ]));
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(serde_json::from_value::<Event>(value).unwrap(), event);
        assert!(
            event
                .digest_payload()
                .unwrap()
                .get("external_ref")
                .is_some()
        );

        event.kind = EventKind::StrandCreate;
        let mut portal = serde_json::to_value(&event).unwrap();
        assert!(serde_json::from_value::<Event>(portal.clone()).is_err());
        portal["external_ref"] = json!({"protocol":"slack","instance_id":"T1","location_id":"C1"});
        let parsed: Event = serde_json::from_value(portal.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), portal);
        portal["external_ref"]["external_id"] = json!("C1");
        assert!(serde_json::from_value::<Event>(portal).is_err());

        let mut invalid = serde_json::to_value(base_event()).unwrap();
        invalid["external_ref"] = json!({"protocol": "slack"});
        assert!(serde_json::from_value::<Event>(invalid).is_err());
    }
}
