use arkret_canonical::{Timestamp, string_marker};
use arkret_wire::{
    AccountId, ActorId, BlobRef, DetachedObjectSignature, Did, DidCoreId, Event, EventId, Hash,
    RealmId, StrandId,
};
use serde::{Deserialize, Serialize};

use crate::governance::peer_contact::{ContactIntroductionEvidence, PeerContactAddress};

fn validate_contact_signature(signature: &DetachedObjectSignature) -> arkret_wire::Result<()> {
    let text = signature.signature.as_str();
    if !arkret_canonical::base64url_decode(text)
        .is_ok_and(|bytes| bytes.len() == 64 && arkret_canonical::base64url_encode(bytes) == text)
    {
        return Err(arkret_wire::WireError::Protocol(
            "Contact signature requires exactly 64 canonical Ed25519 bytes".to_owned(),
        ));
    }
    Ok(())
}
fn deserialize_contact_signature<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<DetachedObjectSignature, D::Error> {
    let signature = DetachedObjectSignature::deserialize(deserializer)?;
    validate_contact_signature(&signature).map_err(serde::de::Error::custom)?;
    Ok(signature)
}
fn contact_signature_bytes(
    domain: &str,
    unsigned: &impl Serialize,
) -> arkret_canonical::Result<Vec<u8>> {
    let mut transcript = domain.as_bytes().to_vec();
    transcript.push(b'\n');
    transcript.extend(arkret_canonical::canonical_json_bytes(unsigned)?);
    Ok(transcript)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactPeer {
    Human {
        account_id: AccountId,
    },
    Agent {
        actor_id: ActorId,
        controller_account_id: AccountId,
    },
}

impl ContactPeer {
    /// Normalize a Contact participant to the actor role used by pair ordering
    /// and Contact receipts. Human principals are actors in this protocol
    /// context; this explicit conversion prevents a generic cross-role `From`.
    pub fn contact_actor_id(&self) -> ActorId {
        match self {
            Self::Human { account_id } => ActorId::account(account_id.clone()),
            Self::Agent { actor_id, .. } => actor_id.clone(),
        }
    }

    /// Station that accepts private delivery for this participant.
    pub fn delivery_station_id(&self) -> &DidCoreId {
        match self {
            Self::Human { account_id } => &account_id.station_id,
            Self::Agent {
                controller_account_id,
                ..
            } => &controller_account_id.station_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactScope {
    Invite,
    DirectMessage,
    VoiceCall,
    VideoCall,
    Presence,
}

/// The exact producer key authenticated by an enclosing Contact source
/// receipt or lineage. It has no reusable authorization or authority semantics.
///
/// `schemas/contact-operations.schema.json#/$defs/contact_producer_signer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactProducerSigner {
    Direct(ContactDirectProducerSigner),
    Delegated(ContactDelegatedProducerSigner),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactDirectProducerSigner {
    pub verification_method: arkret_wire::DidUrl,
    #[serde(deserialize_with = "deserialize_contact_producer_key")]
    pub public_key_base64url: arkret_wire::Base64UrlString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactDelegatedProducerSigner {
    pub verification_method: arkret_wire::DidUrl,
    #[serde(deserialize_with = "deserialize_contact_producer_key")]
    pub public_key_base64url: arkret_wire::Base64UrlString,
    pub delegated_actor_did: Did,
}
fn deserialize_contact_producer_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<arkret_wire::Base64UrlString, D::Error> {
    let value = arkret_wire::Base64UrlString::deserialize(deserializer)?;
    let bytes =
        arkret_canonical::base64url_decode(value.as_str()).map_err(serde::de::Error::custom)?;
    if bytes.len() != 32 || arkret_canonical::base64url_encode(&bytes) != value.as_str() {
        return Err(serde::de::Error::custom(
            "Contact producer key must be canonical Ed25519 raw32",
        ));
    }
    Ok(value)
}
impl ContactProducerSigner {
    pub fn direct(
        verification_method: arkret_wire::DidUrl,
        public_key_base64url: arkret_wire::Base64UrlString,
    ) -> arkret_wire::Result<Self> {
        let value = Self::Direct(ContactDirectProducerSigner {
            verification_method,
            public_key_base64url,
        });
        value.validate()?;
        Ok(value)
    }

    pub fn delegated(
        verification_method: arkret_wire::DidUrl,
        public_key_base64url: arkret_wire::Base64UrlString,
        delegated_actor_did: Did,
    ) -> arkret_wire::Result<Self> {
        let value = Self::Delegated(ContactDelegatedProducerSigner {
            verification_method,
            public_key_base64url,
            delegated_actor_did,
        });
        value.validate()?;
        Ok(value)
    }

    pub fn verification_method(&self) -> &arkret_wire::DidUrl {
        match self {
            Self::Direct(value) => &value.verification_method,
            Self::Delegated(value) => &value.verification_method,
        }
    }

    pub fn public_key_base64url(&self) -> &arkret_wire::Base64UrlString {
        match self {
            Self::Direct(value) => &value.public_key_base64url,
            Self::Delegated(value) => &value.public_key_base64url,
        }
    }

    pub fn delegated_actor_did(&self) -> Option<&Did> {
        match self {
            Self::Direct(_) => None,
            Self::Delegated(value) => Some(&value.delegated_actor_did),
        }
    }

    /// Check the standalone source object's holder constraint. The enclosing
    /// carrier must also check the original Event's executor and exact actor.
    pub fn validate_for_holder(&self, holder: &ContactPeer) -> arkret_wire::Result<()> {
        self.validate()?;
        if let Some(did) = self.delegated_actor_did()
            && (!matches!(holder, ContactPeer::Agent { .. })
                || Some(&arkret_wire::project_did_to_core_id(did)?)
                    != holder.contact_actor_id().signing_principal_id())
        {
            return Err(arkret_wire::WireError::Protocol(
                "delegated Contact producer does not bind the Agent holder".into(),
            ));
        }
        Ok(())
    }

    /// Structural binding only: source signatures and the independently
    /// authenticated Agent native identity are verified by the receiving gate.
    pub fn validate_for_event(
        &self,
        event: &Event,
        holder: &ContactPeer,
    ) -> arkret_wire::Result<()> {
        self.validate_for_holder(holder)?;
        if event.actor_id != holder.contact_actor_id()
            || event.actor_id.as_account_id().is_none()
            || event.executed_by.is_some() != self.delegated_actor_did().is_some()
        {
            return Err(arkret_wire::WireError::Protocol(
                "Contact producer branch differs from the exact Event actor/executor".into(),
            ));
        }
        if let ContactPeer::Agent {
            controller_account_id,
            ..
        } = holder
            && (event.actor_id.fixed_route_service_id() != Some(&controller_account_id.station_id)
                || event.executed_by.as_ref().is_some_and(|executor| {
                    executor != &ActorId::account(controller_account_id.clone())
                }))
        {
            return Err(arkret_wire::WireError::Protocol(
                "Contact executor differs from the complete Agent controller account".into(),
            ));
        }
        Ok(())
    }

    pub fn public_key_bytes(&self) -> arkret_wire::Result<[u8; 32]> {
        let bytes = arkret_canonical::base64url_decode(self.public_key_base64url().as_str())
            .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?;
        if arkret_canonical::base64url_encode(&bytes) != self.public_key_base64url().as_str() {
            return Err(arkret_wire::WireError::Protocol(
                "Contact producer key is not canonical unpadded base64url".into(),
            ));
        }
        bytes.try_into().map_err(|_| {
            arkret_wire::WireError::Protocol("Contact producer key must be Ed25519 raw32".into())
        })
    }
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.public_key_bytes().map(|_| ())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RequestAcceptanceReceiptCore {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    pub holder: ContactPeer,
    pub peer: ContactPeer,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub initial_contact_round_id: Option<Hash>,
    pub revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: Option<EventId>,
    #[serde(rename = "request_event_id")]
    pub request_event_ref: EventId,
    pub producer_signer: ContactProducerSigner,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub issuer_id: DidCoreId,
}

impl RequestAcceptanceReceiptCore {
    pub fn request_digest(&self) -> Hash {
        self.request_event_ref.event_digest()
    }

    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.producer_signer.validate_for_holder(&self.holder)?;
        validate_contact_operation_version(self.revision, self.predecessor_event_ref.as_ref())?;
        if self.holder.delivery_station_id() != &self.issuer_id
            || self.holder.contact_actor_id() == self.peer.contact_actor_id()
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid Contact request acceptance receipt core".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RequestAcceptanceReceipt {
    pub core: RequestAcceptanceReceiptCore,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

#[derive(Serialize)]
struct UnsignedRequestAcceptanceReceipt {
    core: RequestAcceptanceReceiptCore,
}

impl RequestAcceptanceReceipt {
    /// Build the exact unsigned transcript and request its real historical source
    /// signature once. The caller selects and authenticates that historical key;
    /// no incomplete signed object or placeholder signature is constructed.
    pub fn sign_with(
        core: RequestAcceptanceReceiptCore,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        core.validate()?;
        let unsigned = UnsignedRequestAcceptanceReceipt { core };
        let signature = sign(&contact_signature_bytes(
            "ak.contact.request_acceptance_receipt.v1",
            &unsigned,
        )?)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            core: unsigned.core,
            signature,
        })
    }

    /// Exact non-recursive transcript signed by the accepting source Station.
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        contact_signature_bytes(
            "ak.contact.request_acceptance_receipt.v1",
            &UnsignedRequestAcceptanceReceipt {
                core: self.core.clone(),
            },
        )
    }

    /// RFC 8785/JCS digest of the complete signed receipt used by Contact round
    /// payloads and receipt-to-Event bindings.
    pub fn computed_receipt_digest(&self) -> arkret_wire::Result<Hash> {
        Hash::new(arkret_canonical::canonical_sha256(self)?).map_err(Into::into)
    }

    /// Validate the closed core and signer identity. Historical
    /// issuer-key and signature verification remains a separate cryptographic
    /// step because it needs the issuer DID document at `accepted_at`.
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        self.core.validate()?;
        validate_contact_signature(&self.signature)?;
        let signer = self
            .signature
            .verification_method
            .as_str()
            .split_once('#')
            .map(|(did, _)| did)
            .ok_or_else(|| {
                arkret_wire::WireError::Protocol(
                    "Contact request acceptance receipt signer is not a DID URL".to_owned(),
                )
            })?;
        let signer = Did::new(signer).and_then(|did| arkret_wire::project_did_to_core_id(&did))?;
        if signer != self.core.issuer_id {
            return Err(arkret_wire::WireError::Protocol(
                "Contact request acceptance receipt signer is not its issuer".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Exact issuer-local successor cursor copied from an accepted Contact list
/// projection into the next scope-update or tombstone prepare request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactNextPrepareInput {
    pub contact_round_id: Hash,
    /// Next holder operation revision in the direction lifetime.
    pub revision: u64,
    /// Current accepted lineage head, used as the next Event predecessor.
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: EventId,
}

impl ContactNextPrepareInput {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        if self.revision < 2 {
            return Err(arkret_wire::WireError::Protocol(
                "Contact next_prepare_input.revision must be at least 2".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactCurrentProof {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    pub holder: ContactPeer,
    pub peer: ContactPeer,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub initial_contact_round_id: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub contact_round_id: Option<Hash>,
    pub issuer_id: DidCoreId,
    #[serde(rename = "head_event_id")]
    pub head_event_ref: EventId,
    pub revision: u64,
    pub scope_instances: Vec<ContactScopeInstance>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub closed_round: Option<Box<ContactRoundClosure>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub cache_expires_at: Timestamp,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

#[derive(Serialize)]
struct UnsignedContactCurrentProof {
    trust_domain_id: arkret_wire::TrustDomainId,
    holder: ContactPeer,
    peer: ContactPeer,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    initial_contact_round_id: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    contact_round_id: Option<Hash>,
    issuer_id: DidCoreId,
    #[serde(rename = "head_event_id")]
    head_event_ref: EventId,
    revision: u64,
    scope_instances: Vec<ContactScopeInstance>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    closed_round: Option<Box<ContactRoundClosure>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    cache_expires_at: Timestamp,
}

impl ContactCurrentProof {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        trust_domain_id: arkret_wire::TrustDomainId,
        holder: ContactPeer,
        peer: ContactPeer,
        initial_contact_round_id: Option<Hash>,
        contact_round_id: Option<Hash>,
        issuer_id: DidCoreId,
        head_event_ref: EventId,
        revision: u64,
        scope_instances: Vec<ContactScopeInstance>,
        closed_round: Option<Box<ContactRoundClosure>>,
        issued_at: Timestamp,
        cache_expires_at: Timestamp,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        let unsigned = UnsignedContactCurrentProof {
            trust_domain_id,
            holder,
            peer,
            initial_contact_round_id,
            contact_round_id,
            issuer_id,
            head_event_ref,
            revision,
            scope_instances,
            closed_round,
            issued_at,
            cache_expires_at,
        };
        let signature = sign(&contact_signature_bytes(
            "ak.contact.contact_current_proof.v1",
            &unsigned,
        )?)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            trust_domain_id: unsigned.trust_domain_id,
            holder: unsigned.holder,
            peer: unsigned.peer,
            initial_contact_round_id: unsigned.initial_contact_round_id,
            contact_round_id: unsigned.contact_round_id,
            issuer_id: unsigned.issuer_id,
            head_event_ref: unsigned.head_event_ref,
            revision: unsigned.revision,
            scope_instances: unsigned.scope_instances,
            closed_round: unsigned.closed_round,
            issued_at: unsigned.issued_at,
            cache_expires_at: unsigned.cache_expires_at,
            signature,
        })
    }
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        contact_signature_bytes(
            "ak.contact.contact_current_proof.v1",
            &UnsignedContactCurrentProof {
                trust_domain_id: self.trust_domain_id.clone(),
                holder: self.holder.clone(),
                peer: self.peer.clone(),
                initial_contact_round_id: self.initial_contact_round_id.clone(),
                contact_round_id: self.contact_round_id.clone(),
                issuer_id: self.issuer_id.clone(),
                head_event_ref: self.head_event_ref.clone(),
                revision: self.revision,
                scope_instances: self.scope_instances.clone(),
                closed_round: self.closed_round.clone(),
                issued_at: self.issued_at,
                cache_expires_at: self.cache_expires_at,
            },
        )
    }
    pub fn head_digest(&self) -> Hash {
        self.head_event_ref.event_digest()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactRoundRequestRef {
    #[serde(rename = "request_event_id")]
    pub request_event_ref: EventId,
    pub request_acceptance_receipt_digest: Hash,
}

/// Compare complete EventId wire strings, never decoded digests or receipt hashes.
pub fn compare_contact_request_event_refs(left: &EventId, right: &EventId) -> std::cmp::Ordering {
    left.as_str().as_bytes().cmp(right.as_str().as_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactRound {
    Normal {
        sorted_pair_member_ids: [ActorId; 2],
        #[serde(rename = "request_event_id")]
        request_event_ref: EventId,
        request_acceptance_receipt_digest: Hash,
    },
    Glare {
        sorted_pair_member_ids: [ActorId; 2],
        requests: [ContactRoundRequestRef; 2],
    },
}

impl ContactRound {
    pub fn compute_id(&self) -> arkret_wire::Result<Hash> {
        self.validate_canonical_order()?;
        Hash::new(arkret_canonical::domain_prefixed_canonical_sha256(
            "ak.contact.round.v1",
            self,
        )?)
        .map_err(Into::into)
    }

    /// Check the received core without changing its signed array order.
    pub fn validate_canonical_order(&self) -> arkret_wire::Result<()> {
        let participants = match self {
            Self::Normal {
                sorted_pair_member_ids,
                ..
            }
            | Self::Glare {
                sorted_pair_member_ids,
                ..
            } => sorted_pair_member_ids,
        };
        let first = arkret_canonical::canonical_json_bytes(&participants[0])?;
        let second = arkret_canonical::canonical_json_bytes(&participants[1])?;
        if first >= second {
            return Err(arkret_wire::WireError::Protocol(
                "Contact round participants must be distinct and strictly JCS-byte ordered"
                    .to_owned(),
            ));
        }
        if let Self::Glare { requests, .. } = self
            && !compare_contact_request_event_refs(
                &requests[0].request_event_ref,
                &requests[1].request_event_ref,
            )
            .is_lt()
        {
            return Err(arkret_wire::WireError::Protocol(
                "Contact glare request refs must be distinct and strictly wire-byte ordered"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn normal_from_request_receipt(
        receipt: &RequestAcceptanceReceipt,
    ) -> arkret_wire::Result<Self> {
        receipt.validate_shape()?;
        let mut pair = [
            receipt.core.holder.contact_actor_id(),
            receipt.core.peer.contact_actor_id(),
        ];
        if arkret_canonical::canonical_json_bytes(&pair[0])?
            > arkret_canonical::canonical_json_bytes(&pair[1])?
        {
            pair.swap(0, 1);
        }
        let round = Self::Normal {
            sorted_pair_member_ids: pair,
            request_event_ref: receipt.core.request_event_ref.clone(),
            request_acceptance_receipt_digest: receipt.computed_receipt_digest()?,
        };
        round.validate_canonical_order()?;
        Ok(round)
    }

    /// Construct a local core from exact receipts. Signature/current-proof validation is separate.
    /// Receiving verifiers must validate their received core before comparing it to this result.
    pub fn glare_from_request_receipts(
        receipts: &[RequestAcceptanceReceipt; 2],
    ) -> arkret_wire::Result<Self> {
        let mut participants = [
            receipts[0].core.holder.contact_actor_id(),
            receipts[1].core.holder.contact_actor_id(),
        ];
        if receipts[0].core.peer.contact_actor_id() != participants[1]
            || receipts[1].core.peer.contact_actor_id() != participants[0]
            || participants[0] == participants[1]
        {
            return Err(arkret_wire::WireError::Protocol(
                "Contact glare receipts must cover the exact reverse pair".to_owned(),
            ));
        }
        if arkret_canonical::canonical_json_bytes(&participants[0])?
            > arkret_canonical::canonical_json_bytes(&participants[1])?
        {
            participants.swap(0, 1);
        }
        let mut requests = [
            ContactRoundRequestRef {
                request_event_ref: receipts[0].core.request_event_ref.clone(),
                request_acceptance_receipt_digest: Hash::new(arkret_canonical::canonical_sha256(
                    &receipts[0],
                )?)?,
            },
            ContactRoundRequestRef {
                request_event_ref: receipts[1].core.request_event_ref.clone(),
                request_acceptance_receipt_digest: Hash::new(arkret_canonical::canonical_sha256(
                    &receipts[1],
                )?)?,
            },
        ];
        requests.sort_by(|left, right| {
            compare_contact_request_event_refs(&left.request_event_ref, &right.request_event_ref)
        });
        let round = Self::Glare {
            sorted_pair_member_ids: participants,
            requests,
        };
        round.validate_canonical_order()?;
        Ok(round)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct NormalResponseAcceptanceReceipt {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub initial_contact_round_id: Option<Hash>,
    pub revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: Option<EventId>,
    pub contact_round_id: Hash,
    pub request_receipt: RequestAcceptanceReceipt,
    #[serde(rename = "response_event_id")]
    pub response_event_ref: EventId,
    pub producer_signer: ContactProducerSigner,
    pub outgoing_slot_absence_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub issuer_id: DidCoreId,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

#[derive(Serialize)]
struct UnsignedNormalResponseAcceptanceReceipt {
    trust_domain_id: arkret_wire::TrustDomainId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    initial_contact_round_id: Option<Hash>,
    revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    predecessor_event_ref: Option<EventId>,
    contact_round_id: Hash,
    request_receipt: RequestAcceptanceReceipt,
    #[serde(rename = "response_event_id")]
    response_event_ref: EventId,
    producer_signer: ContactProducerSigner,
    outgoing_slot_absence_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    accepted_at: Timestamp,
    issuer_id: DidCoreId,
}

impl NormalResponseAcceptanceReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        trust_domain_id: arkret_wire::TrustDomainId,
        initial_contact_round_id: Option<Hash>,
        revision: u64,
        predecessor_event_ref: Option<EventId>,
        contact_round_id: Hash,
        request_receipt: RequestAcceptanceReceipt,
        response_event_ref: EventId,
        producer_signer: ContactProducerSigner,
        outgoing_slot_absence_digest: Hash,
        accepted_at: Timestamp,
        issuer_id: DidCoreId,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        let unsigned = UnsignedNormalResponseAcceptanceReceipt {
            trust_domain_id,
            initial_contact_round_id,
            revision,
            predecessor_event_ref,
            contact_round_id,
            request_receipt,
            response_event_ref,
            producer_signer,
            outgoing_slot_absence_digest,
            accepted_at,
            issuer_id,
        };
        let signature = sign(&contact_signature_bytes(
            "ak.contact.normal_response_acceptance_receipt.v1",
            &unsigned,
        )?)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            trust_domain_id: unsigned.trust_domain_id,
            initial_contact_round_id: unsigned.initial_contact_round_id,
            revision: unsigned.revision,
            predecessor_event_ref: unsigned.predecessor_event_ref,
            contact_round_id: unsigned.contact_round_id,
            request_receipt: unsigned.request_receipt,
            response_event_ref: unsigned.response_event_ref,
            producer_signer: unsigned.producer_signer,
            outgoing_slot_absence_digest: unsigned.outgoing_slot_absence_digest,
            accepted_at: unsigned.accepted_at,
            issuer_id: unsigned.issuer_id,
            signature,
        })
    }
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        contact_signature_bytes(
            "ak.contact.normal_response_acceptance_receipt.v1",
            &UnsignedNormalResponseAcceptanceReceipt {
                trust_domain_id: self.trust_domain_id.clone(),
                initial_contact_round_id: self.initial_contact_round_id.clone(),
                revision: self.revision,
                predecessor_event_ref: self.predecessor_event_ref.clone(),
                contact_round_id: self.contact_round_id.clone(),
                request_receipt: self.request_receipt.clone(),
                response_event_ref: self.response_event_ref.clone(),
                producer_signer: self.producer_signer.clone(),
                outgoing_slot_absence_digest: self.outgoing_slot_absence_digest.clone(),
                accepted_at: self.accepted_at,
                issuer_id: self.issuer_id.clone(),
            },
        )
    }
    pub fn response_digest(&self) -> Hash {
        self.response_event_ref.event_digest()
    }
}

string_marker!(ContactTombstoneEvidenceKind, Tombstone, "tombstone");

string_marker!(
    ContactScopeUpdateSchema,
    V1,
    "ak.schema.contact_scope_update.v1"
);

string_marker!(
    PeerContactMirrorReceiptDomain,
    V1,
    "ak.peer_contact.mirror_receipt.v1"
);

string_marker!(
    PeerContactControlReceiptDomain,
    V1,
    "ak.peer_contact.control_receipt.v1"
);

#[cfg(test)]
mod contact_list_projection_tests;

include!("generated/contact_operations_contracts.rs");

mod current_state;
pub use current_state::{
    ContactDirectionCurrent, ContactPrivateState, peer_contact_control_result_digest,
    validate_contact_operation_version,
};

mod lineage;
pub use lineage::*;
mod scope;
pub use scope::*;
mod mirror;
pub use mirror::*;
