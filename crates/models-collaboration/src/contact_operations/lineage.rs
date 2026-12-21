use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum OutgoingRequestState {
    Absent,
}

/// Bounded exact slot observation covered by the absence digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct OutgoingSlotAbsenceTranscript {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    pub sorted_pair_member_ids: [ActorId; 2],
    pub request_slot_owner: ActorId,
    pub contact_round_id: Hash,
    #[serde(rename = "request_event_id")]
    pub request_event_ref: EventId,
    pub revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: Option<EventId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub observed_at: Timestamp,
    pub outgoing_request_state: OutgoingRequestState,
}

impl OutgoingSlotAbsenceTranscript {
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        let pair_bytes = self
            .sorted_pair_member_ids
            .iter()
            .map(arkret_canonical::canonical_json_bytes)
            .collect::<arkret_canonical::Result<Vec<_>>>()?;
        if pair_bytes[0] >= pair_bytes[1]
            || !self
                .sorted_pair_member_ids
                .contains(&self.request_slot_owner)
            || self.revision == 0
            || (self.revision == 1) == self.predecessor_event_ref.is_some()
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid Contact outgoing-slot-absence transcript".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_bytes(&self) -> arkret_wire::Result<Vec<u8>> {
        self.validate_shape()?;
        arkret_canonical::canonical_json_bytes(self).map_err(Into::into)
    }

    pub fn digest(&self) -> arkret_wire::Result<Hash> {
        self.validate_shape()?;
        Hash::new(arkret_canonical::domain_prefixed_canonical_sha256(
            arkret_wire::DomainSeparationId::CONTACT_NO_OUTGOING_SLOT_V1,
            self,
        )?)
        .map_err(Into::into)
    }

    pub fn verify_digest(&self, expected: &Hash) -> arkret_wire::Result<()> {
        if &self.digest()? != expected {
            return Err(arkret_wire::WireError::Protocol(
                "Contact outgoing-slot-absence digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RejectAcceptanceReceipt {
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
    pub request_receipt: RequestAcceptanceReceipt,
    #[serde(rename = "reject_event_id")]
    pub reject_event_ref: EventId,
    pub producer_signer: ContactProducerSigner,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub issuer_id: DidCoreId,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

#[derive(Serialize)]
pub(super) struct UnsignedRejectAcceptanceReceipt {
    pub(super) trust_domain_id: arkret_wire::TrustDomainId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) initial_contact_round_id: Option<Hash>,
    pub(super) revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    pub(super) predecessor_event_ref: Option<EventId>,
    pub(super) request_receipt: RequestAcceptanceReceipt,
    #[serde(rename = "reject_event_id")]
    pub(super) reject_event_ref: EventId,
    pub(super) producer_signer: ContactProducerSigner,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) accepted_at: Timestamp,
    pub(super) issuer_id: DidCoreId,
}

impl RejectAcceptanceReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        trust_domain_id: arkret_wire::TrustDomainId,
        initial_contact_round_id: Option<Hash>,
        revision: u64,
        predecessor_event_ref: Option<EventId>,
        request_receipt: RequestAcceptanceReceipt,
        reject_event_ref: EventId,
        producer_signer: ContactProducerSigner,
        accepted_at: Timestamp,
        issuer_id: DidCoreId,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        let unsigned = UnsignedRejectAcceptanceReceipt {
            trust_domain_id,
            initial_contact_round_id,
            revision,
            predecessor_event_ref,
            request_receipt,
            reject_event_ref,
            producer_signer,
            accepted_at,
            issuer_id,
        };
        let signature = sign(&contact_signature_bytes(
            "ak.contact.reject_acceptance_receipt.v1",
            &unsigned,
        )?)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            trust_domain_id: unsigned.trust_domain_id,
            initial_contact_round_id: unsigned.initial_contact_round_id,
            revision: unsigned.revision,
            predecessor_event_ref: unsigned.predecessor_event_ref,
            request_receipt: unsigned.request_receipt,
            reject_event_ref: unsigned.reject_event_ref,
            producer_signer: unsigned.producer_signer,
            accepted_at: unsigned.accepted_at,
            issuer_id: unsigned.issuer_id,
            signature,
        })
    }
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        contact_signature_bytes(
            "ak.contact.reject_acceptance_receipt.v1",
            &UnsignedRejectAcceptanceReceipt {
                trust_domain_id: self.trust_domain_id.clone(),
                initial_contact_round_id: self.initial_contact_round_id.clone(),
                revision: self.revision,
                predecessor_event_ref: self.predecessor_event_ref.clone(),
                request_receipt: self.request_receipt.clone(),
                reject_event_ref: self.reject_event_ref.clone(),
                producer_signer: self.producer_signer.clone(),
                accepted_at: self.accepted_at,
                issuer_id: self.issuer_id.clone(),
            },
        )
    }
    pub fn reject_digest(&self) -> Hash {
        self.reject_event_ref.event_digest()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactLineage {
    pub trust_domain_id: arkret_wire::TrustDomainId,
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
    pub issuer: ContactPeer,
    pub peer: ContactPeer,
    pub revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: Option<EventId>,
    #[serde(rename = "event_id")]
    pub event_ref: EventId,
    pub producer_signer: ContactProducerSigner,
    pub granted_to_peer_scopes: Vec<ContactScope>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

#[derive(Serialize)]
pub(super) struct UnsignedContactLineage {
    pub(super) trust_domain_id: arkret_wire::TrustDomainId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) initial_contact_round_id: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) contact_round_id: Option<Hash>,
    pub(super) issuer: ContactPeer,
    pub(super) peer: ContactPeer,
    pub(super) revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "predecessor_event_id")]
    pub(super) predecessor_event_ref: Option<EventId>,
    #[serde(rename = "event_id")]
    pub(super) event_ref: EventId,
    pub(super) producer_signer: ContactProducerSigner,
    pub(super) granted_to_peer_scopes: Vec<ContactScope>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) accepted_at: Timestamp,
}

impl ContactLineage {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with(
        trust_domain_id: arkret_wire::TrustDomainId,
        initial_contact_round_id: Option<Hash>,
        contact_round_id: Option<Hash>,
        issuer: ContactPeer,
        peer: ContactPeer,
        revision: u64,
        predecessor_event_ref: Option<EventId>,
        event_ref: EventId,
        producer_signer: ContactProducerSigner,
        granted_to_peer_scopes: Vec<ContactScope>,
        accepted_at: Timestamp,
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        let unsigned = UnsignedContactLineage {
            trust_domain_id,
            initial_contact_round_id,
            contact_round_id,
            issuer,
            peer,
            revision,
            predecessor_event_ref,
            event_ref,
            producer_signer,
            granted_to_peer_scopes,
            accepted_at,
        };
        let signature = sign(&contact_signature_bytes(
            "ak.contact.contact_lineage.v1",
            &unsigned,
        )?)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            trust_domain_id: unsigned.trust_domain_id,
            initial_contact_round_id: unsigned.initial_contact_round_id,
            contact_round_id: unsigned.contact_round_id,
            issuer: unsigned.issuer,
            peer: unsigned.peer,
            revision: unsigned.revision,
            predecessor_event_ref: unsigned.predecessor_event_ref,
            event_ref: unsigned.event_ref,
            producer_signer: unsigned.producer_signer,
            granted_to_peer_scopes: unsigned.granted_to_peer_scopes,
            accepted_at: unsigned.accepted_at,
            signature,
        })
    }
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        contact_signature_bytes(
            "ak.contact.contact_lineage.v1",
            &UnsignedContactLineage {
                trust_domain_id: self.trust_domain_id.clone(),
                initial_contact_round_id: self.initial_contact_round_id.clone(),
                contact_round_id: self.contact_round_id.clone(),
                issuer: self.issuer.clone(),
                peer: self.peer.clone(),
                revision: self.revision,
                predecessor_event_ref: self.predecessor_event_ref.clone(),
                event_ref: self.event_ref.clone(),
                producer_signer: self.producer_signer.clone(),
                granted_to_peer_scopes: self.granted_to_peer_scopes.clone(),
                accepted_at: self.accepted_at,
            },
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactOperationRequestBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub signed_event: Event,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub introduction_evidence: Option<ContactIntroductionEvidence>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactAcceptRequestBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub signed_event: Event,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactRejectRequestBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub signed_event: Event,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactScopeUpdateRequestBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub signed_event: Event,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactTombstoneRequestBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub signed_event: Event,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactPrestateRequestBody {
    pub trust_domain: arkret_wire::TrustDomainId,
    pub peer: ContactPeer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactPrestateState {
    NeverWritten,
    WrittenPending,
    Active,
    Closed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactOwnDirectionHead {
    pub revision: u64,
    pub head_event_id: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub first_round_id: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_round_id: Option<Hash>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactInboundPendingRequest {
    pub request_event_id: EventId,
    pub acceptance_receipt_digest: Hash,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub peer_round_id: Option<Hash>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactActiveRelationship {
    pub first_round_id: Hash,
    pub current_round_id: Hash,
    pub granted_to_peer_scopes: Vec<ContactScope>,
    pub granted_by_peer_scopes: Vec<ContactScope>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactClosedFact {
    pub closed_at_revision: u64,
    pub closed_event_id: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub first_round_id: Option<Hash>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactPrestateResponseBody {
    pub state: ContactPrestateState,
    pub trust_domain: arkret_wire::TrustDomainId,
    pub peer: ContactPeer,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub own_direction_head: Option<ContactOwnDirectionHead>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub inbound_pending_request: Option<ContactInboundPendingRequest>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub active_relationship: Option<ContactActiveRelationship>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub closed_fact: Option<ContactClosedFact>,
}

impl ContactPrestateResponseBody {
    pub fn validate_for_request(
        &self,
        request: &ContactPrestateRequestBody,
    ) -> arkret_wire::Result<()> {
        if self.peer != request.peer
            || self.trust_domain != request.trust_domain
            || self.own_direction_head.is_some()
                == (self.state == ContactPrestateState::NeverWritten)
            || self.closed_fact.is_some() != (self.state == ContactPrestateState::Closed)
            || self
                .closed_fact
                .as_ref()
                .is_some_and(|fact| !(1..=9_007_199_254_740_991).contains(&fact.closed_at_revision))
            || self.active_relationship.is_some() != (self.state == ContactPrestateState::Active)
            || self
                .own_direction_head
                .as_ref()
                .is_some_and(|h| !(1..=9_007_199_254_740_991).contains(&h.revision))
        {
            return Err(arkret_wire::WireError::Protocol(
                "inconsistent exact contact prestate".into(),
            ));
        }
        Ok(())
    }
}
