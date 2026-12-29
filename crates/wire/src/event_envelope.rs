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

/// Immutable creation facts bound to every signed Realm message revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageCreationContext {
    pub strand_id: crate::StrandId,
    pub created_by: ActorId,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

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

/// Deserialization checks the envelope only. Before admission, validate the
/// payload against the exact event kind and enforce its domain and scope rules.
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

impl Event {
    /// Decode directly from the payload map. Callers must check the expected
    /// kind separately. A successful decode does not establish admission.
    pub fn decode_payload<'de, P: Deserialize<'de>>(&'de self) -> serde_json::Result<P> {
        use serde::de::value::{BorrowedStrDeserializer, MapDeserializer};
        let entries = self
            .payload
            .iter()
            .map(|(k, v)| (BorrowedStrDeserializer::new(k.as_str()), v));
        P::deserialize(MapDeserializer::new(entries))
    }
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
mod scope_mls_group_id_tests;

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

#[cfg(test)]
mod event_wire_surface_tests;

mod registration;
pub use registration::*;
mod scope;
pub use scope::*;
