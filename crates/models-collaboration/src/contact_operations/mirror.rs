use super::*;

impl PeerContactMirrorReceipt {
    pub fn sign_with(
        request_digest: Hash,
        signed_event_ref: EventId,
        outcome: PeerContactAdmissionAttemptOutcome,
        recipient_id: DidCoreId,
        received_at: Timestamp,
        issuer_id: DidCoreId,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        #[derive(Serialize)]
        struct Body<'a> {
            request_digest: &'a Hash,
            signed_event_id: &'a EventId,
            outcome: PeerContactAdmissionAttemptOutcome,
            recipient_id: &'a DidCoreId,
            #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
            received_at: Timestamp,
            issuer_id: &'a DidCoreId,
        }
        let bytes = contact_signature_bytes(
            arkret_wire::DomainSeparationId::PEER_CONTACT_MIRROR_RECEIPT_V1,
            &Body {
                request_digest: &request_digest,
                signed_event_id: &signed_event_ref,
                outcome,
                recipient_id: &recipient_id,
                received_at,
                issuer_id: &issuer_id,
            },
        )?;
        let signature = sign(&bytes)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            request_digest,
            signed_event_ref,
            outcome,
            recipient_id,
            received_at,
            issuer_id,
            signature,
        })
    }
}

impl PeerContactMirrorReceipt {
    pub fn signed_event_digest(&self) -> Hash {
        self.signed_event_ref.event_digest()
    }

    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        canonical_signing_bytes_without_signature(
            self,
            arkret_wire::DomainSeparationId::PEER_CONTACT_MIRROR_RECEIPT_V1,
        )
    }
}

pub(super) fn canonical_signing_bytes_without_signature(
    value: &impl Serialize,
    domain: &str,
) -> arkret_canonical::Result<Vec<u8>> {
    let mut unsigned = serde_json::to_value(value)?;
    let object = unsigned.as_object_mut().ok_or_else(|| {
        arkret_canonical::CanonicalError::Protocol(
            "signed Contact evidence must serialize as an object".to_owned(),
        )
    })?;
    object.remove("signature");
    contact_signature_bytes(domain, &unsigned)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum PeerContactControlKind {
    CurrentRefresh,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PeerContactControlReceipt {
    pub request_kind: PeerContactControlKind,
    pub request_digest: Hash,
    pub outcome: PeerContactAdmissionAttemptOutcome,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub control_material_digest: Option<Hash>,
    pub recipient_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub received_at: Timestamp,
    pub issuer_id: DidCoreId,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PeerContactEventSubmitResponseBody {
    pub operation_kind: ContactOperationKind,
    pub status: PeerContactAdmissionAttemptOutcome,
    pub mirror_receipt: PeerContactMirrorReceipt,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_proof: Option<ContactCurrentProof>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retry_after_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation_kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
// A one-shot HTTP body/aggregate: it is built once per request, moved a
// handful of times, then dropped. Boxing the large variant would trade a
// free stack move for a heap allocation on every request and break the
// constructor/pattern shape in every downstream repository, so the size
// skew is accepted deliberately.
#[allow(clippy::large_enum_variant)]
pub enum PeerContactControlSubmitResponseBody {
    CurrentRefresh {
        status: PeerContactAdmissionAttemptOutcome,
        control_receipt: PeerContactControlReceipt,
        material: ContactCurrentMaterial,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PeerContactControlDeferredResponseBody {
    pub operation_kind: PeerContactDeferredOperationKind,
    pub status: PeerContactAdmissionAttemptOutcome,
    pub request_kind: PeerContactControlKind,
    pub control_receipt: PeerContactControlReceipt,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retry_after_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum PeerContactDeferredOperationKind {
    ControlDeferred,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[allow(clippy::large_enum_variant)]
pub enum PeerContactSubmitResponseBody {
    Event(PeerContactEventSubmitResponseBody),
    Control(PeerContactControlSubmitResponseBody),
    ControlDeferred(PeerContactControlDeferredResponseBody),
}

impl PeerContactSubmitResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        use PeerContactAdmissionAttemptOutcome::Deferred;
        let valid = match self {
            Self::Event(outcome) => {
                let deferred = outcome.status == Deferred;
                let valid_proof = match outcome.operation_kind {
                    _ if deferred => outcome.current_proof.is_none(),
                    ContactOperationKind::Reject => outcome.current_proof.is_none(),
                    ContactOperationKind::ScopeUpdate | ContactOperationKind::Tombstone => {
                        outcome.current_proof.is_some()
                    }
                    ContactOperationKind::Request | ContactOperationKind::Response => true,
                };
                outcome.status == outcome.mirror_receipt.outcome
                    && (deferred || outcome.retry_after_ms.is_none())
                    && valid_proof
            }
            Self::Control(PeerContactControlSubmitResponseBody::CurrentRefresh {
                status,
                control_receipt,
                ..
            }) => {
                *status != Deferred
                    && *status == control_receipt.outcome
                    && control_receipt.control_material_digest.is_some()
            }
            Self::ControlDeferred(outcome) => {
                outcome.status == Deferred
                    && outcome.control_receipt.outcome == Deferred
                    && outcome.control_receipt.control_material_digest.is_none()
            }
        };
        if valid {
            Ok(())
        } else {
            Err(arkret_wire::WireError::Protocol(
                "peer Contact receipt, proof or retry hint contradicts outcome".to_owned(),
            ))
        }
    }

    /// Bind the response discriminator to the submitted carrier before consuming evidence.
    pub fn validate_for_request(
        &self,
        request: &PeerContactSubmitRequestBody,
    ) -> arkret_wire::Result<()> {
        use PeerContactSubmitRequestBody as Request;
        self.validate()?;
        let expected = match request {
            Request::Request { .. } => Some(ContactOperationKind::Request),
            Request::Response { .. } => Some(ContactOperationKind::Response),
            Request::Reject { .. } => Some(ContactOperationKind::Reject),
            Request::ScopeUpdate { .. } => Some(ContactOperationKind::ScopeUpdate),
            Request::Tombstone { .. } => Some(ContactOperationKind::Tombstone),
            Request::CurrentRefresh { .. } => None,
        };
        let actual = match self {
            Self::Event(outcome) => Some(outcome.operation_kind),
            Self::Control(_) | Self::ControlDeferred(_) => None,
        };
        if expected != actual {
            return Err(arkret_wire::WireError::Protocol(
                "peer Contact outcome changes submitted operation".to_owned(),
            ));
        }
        Ok(())
    }
}

/// `contact-operations.schema.json#/$defs/contact_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactState {
    PendingOutgoing,
    PendingIncoming,
    Accepted,
    Rejected,
    Expired,
    Tombstoned,
}

/// `contact-operations.schema.json#/$defs/direct_conversation_summary.state`.
///
/// Coordinates of a materialized Direct Conversation are immutable; this only
/// says whether the same conversation is currently sendable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum DirectConversationSummaryState {
    Found,
    Suspended,
}

/// Historical Contact producer selector, never current Device/MLS authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactPeerEndpoint {
    #[serde(rename = "contact_event_id")]
    pub contact_event_ref: EventId,
    pub device_id: arkret_wire::DeviceId,
}

impl ContactPeerEndpoint {
    /// Derive only from a verified source receipt's direct human producer.
    pub fn from_verified_producer(
        account: &AccountId,
        contact_event_ref: EventId,
        producer: &ContactProducerSigner,
    ) -> arkret_wire::Result<Self> {
        let ContactProducerSigner::Direct(producer) = producer else {
            return Err(arkret_wire::WireError::Protocol(
                "human endpoint requires a direct producer".into(),
            ));
        };
        let method = producer.verification_method.as_str();
        let (did, fragment) = method.split_once('#').ok_or_else(|| {
            arkret_wire::WireError::Protocol("device method has no fragment".into())
        })?;
        let did = Did::new(did)?;
        if arkret_wire::project_did_to_core_id(&did)? != account.principal_id {
            return Err(arkret_wire::WireError::Protocol(
                "device method belongs to another principal".into(),
            ));
        }
        let device_id = arkret_wire::DeviceId::new(fragment)?;
        Ok(Self {
            contact_event_ref,
            device_id,
        })
    }
}

/// `contact-operations.schema.json#/$defs/contact_view`.
///
/// The schema's conditional requirements (`next_prepare_input` exactly for
/// `accepted`, `request_event_ref` for `pending_incoming`, `request_message`
/// only there, `effective_scopes == bidirectional_scopes`) are enforced on
/// deserialization through `ContactViewWire`, so a row that reaches a
/// caller has already been checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(try_from = "ContactViewWire")]
pub struct ContactView {
    pub peer: ContactPeer,
    pub state: ContactState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "request_event_id")]
    pub request_event_ref: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub request_message: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "response_event_id")]
    pub response_event_ref: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "tombstone_event_id")]
    pub tombstone_event_ref: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_prepare_input: Option<ContactNextPrepareInput>,
    pub granted_to_peer_scopes: Vec<ContactScope>,
    pub granted_by_peer_scopes: Vec<ContactScope>,
    pub bidirectional_scopes: Vec<ContactScope>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub direct_conversation: Option<DirectConversationSummary>,
    /// Active agents controlled by this contact that currently accept direct
    /// messages from the authenticated actor. Viewer-specific and fail-closed;
    /// clients must not infer it from public selector claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact_agents: Vec<ContactAgentProjection>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub peer_endpoint: Option<ContactPeerEndpoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ContactViewWire {
    pub(super) peer: ContactPeer,
    pub(super) state: ContactState,
    #[serde(default)]
    #[serde(rename = "request_event_id")]
    pub(super) request_event_ref: Option<EventId>,
    #[serde(default, deserialize_with = "deserialize_message")]
    pub(super) request_message: Option<String>,
    #[serde(default)]
    #[serde(rename = "response_event_id")]
    pub(super) response_event_ref: Option<EventId>,
    #[serde(default)]
    #[serde(rename = "tombstone_event_id")]
    pub(super) tombstone_event_ref: Option<EventId>,
    #[serde(default)]
    pub(super) next_prepare_input: Option<ContactNextPrepareInput>,
    pub(super) granted_to_peer_scopes: Vec<ContactScope>,
    pub(super) granted_by_peer_scopes: Vec<ContactScope>,
    pub(super) bidirectional_scopes: Vec<ContactScope>,
    #[serde(default)]
    pub(super) direct_conversation: Option<DirectConversationSummary>,
    #[serde(default)]
    pub(super) contact_agents: Vec<ContactAgentProjection>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) peer_endpoint: Option<ContactPeerEndpoint>,
}

impl TryFrom<ContactViewWire> for ContactView {
    type Error = arkret_wire::WireError;

    fn try_from(wire: ContactViewWire) -> arkret_wire::Result<Self> {
        let row = Self {
            peer: wire.peer,
            state: wire.state,
            request_event_ref: wire.request_event_ref,
            request_message: wire.request_message,
            response_event_ref: wire.response_event_ref,
            tombstone_event_ref: wire.tombstone_event_ref,
            next_prepare_input: wire.next_prepare_input,
            granted_to_peer_scopes: wire.granted_to_peer_scopes,
            granted_by_peer_scopes: wire.granted_by_peer_scopes,
            bidirectional_scopes: wire.bidirectional_scopes,
            direct_conversation: wire.direct_conversation,
            contact_agents: wire.contact_agents,
            peer_endpoint: wire.peer_endpoint,
        };
        row.validate_shape()?;
        Ok(row)
    }
}

impl ContactView {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        if self.peer_endpoint.is_some()
            && (self.state != ContactState::Accepted
                || !matches!(self.peer, ContactPeer::Human { .. }))
        {
            return Err(arkret_wire::WireError::Protocol(
                "peer endpoint requires accepted human row".into(),
            ));
        }
        if self.state == ContactState::PendingIncoming && self.request_event_ref.is_none() {
            return Err(arkret_wire::WireError::Protocol(
                "pending_incoming requires request_event_ref".to_owned(),
            ));
        }
        if let Some(message) = &self.request_message
            && (self.state != ContactState::PendingIncoming
                || !(1..=2000).contains(&message.chars().count()))
        {
            return Err(arkret_wire::WireError::Protocol(
                "request_message requires pending_incoming and 1..2000 characters".to_owned(),
            ));
        }
        if (self.state == ContactState::Accepted) != self.next_prepare_input.is_some() {
            return Err(arkret_wire::WireError::Protocol(
                "next_prepare_input must be present exactly for accepted Contact rows".to_owned(),
            ));
        }
        if let Some(input) = &self.next_prepare_input {
            input.validate_shape()?;
        }
        Ok(())
    }
}

pub(super) fn validate_message(value: &str) -> Result<(), &'static str> {
    if (1..=2000).contains(&value.chars().count()) {
        Ok(())
    } else {
        Err("contact message must contain 1..2000 Unicode scalar values")
    }
}

pub(crate) fn serialize_message<S: serde::Serializer>(
    value: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if let Some(message) = value {
        validate_message(message).map_err(serde::ser::Error::custom)?;
    }
    value.serialize(serializer)
}

pub(crate) fn deserialize_message<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let message = String::deserialize(deserializer)?;
    validate_message(&message).map_err(serde::de::Error::custom)?;
    Ok(Some(message))
}
