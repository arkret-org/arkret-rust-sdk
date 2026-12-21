use super::*;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactScopeInstance {
    pub contact_scope: ContactScope,
    #[serde(rename = "grant_event_id")]
    pub grant_event_ref: EventId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactRoundBasis {
    pub contact_round_id: Hash,
    pub contact_round: ContactRound,
    pub request_receipts: Vec<RequestAcceptanceReceipt>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub normal_response_receipt: Option<NormalResponseAcceptanceReceipt>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub glare_concurrency_attestations: Option<[GlareConcurrencyAttestation; 2]>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactInitialIdentity {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    pub round: ContactRoundBasis,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub events: Vec<Event>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactRoundClosure {
    pub contact_round_id: Hash,
    pub operation: ContactTombstoneEvidence,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactHistoricalScopeInterval {
    pub contact_scope: ContactScope,
    pub grant: ContactOperationEvidence,
    pub round: ContactRoundBasis,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub round_events: Vec<Event>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub closed_by: Option<ContactOperationEvidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactCurrentMaterial {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub initial_identity: Option<ContactInitialIdentity>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub round_evidence: Option<ContactRoundBasis>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub round_events: Option<Vec<Event>>,
    pub head_operation: ContactOperationEvidence,
    pub scope_grants: Vec<ContactOperationEvidence>,
    pub historical_intervals: Vec<ContactHistoricalScopeInterval>,
    pub current_proof: ContactCurrentProof,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactRoundEvidenceBundle {
    pub contact_round_id: Hash,
    pub contact_round: ContactRound,
    pub request_receipts: Vec<RequestAcceptanceReceipt>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub normal_response_receipt: Option<NormalResponseAcceptanceReceipt>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub glare_concurrency_attestations: Option<[GlareConcurrencyAttestation; 2]>,
    pub current_proofs: Vec<ContactCurrentProof>,
    pub initial_identity: ContactInitialIdentity,
    pub scope_grants: Vec<ContactOperationEvidence>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub round_events: Vec<Event>,
    pub current_operations: [ContactOperationEvidence; 2],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[allow(clippy::large_enum_variant)]
pub enum ContactOperationEvidence {
    Request {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        request_receipt: RequestAcceptanceReceipt,
    },
    Response {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        response_receipt: NormalResponseAcceptanceReceipt,
    },
    Reject {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        reject_receipt: RejectAcceptanceReceipt,
    },
    ScopeUpdate {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        lineage: ContactLineage,
    },
    Tombstone {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        lineage: ContactLineage,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactTombstoneEvidence {
    pub kind: ContactTombstoneEvidenceKind,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub signed_event: Event,
    pub lineage: ContactLineage,
}

pub fn validate_contact_evidence_directions(
    bundle: &ContactRoundEvidenceBundle,
) -> arkret_wire::Result<()> {
    let pair = contact_round_participants(&bundle.contact_round);
    let mut proof_peers = std::collections::BTreeSet::new();
    for proof in &bundle.current_proofs {
        let peer = proof.peer.contact_actor_id();
        let subject = if peer == pair[0] {
            &pair[1]
        } else if peer == pair[1] {
            &pair[0]
        } else {
            return Err(arkret_wire::WireError::Protocol(
                "Contact current proof peer is outside the exact pair".to_owned(),
            ));
        };
        let Some(subject_account) = subject.as_account_id() else {
            return Err(arkret_wire::WireError::Protocol(
                "Contact proof subject has no account Station authority".to_owned(),
            ));
        };
        if proof.issuer_id != subject_account.station_id || !proof_peers.insert(peer) {
            return Err(arkret_wire::WireError::Protocol(
                "Contact current proofs do not cover distinct opposite directions".to_owned(),
            ));
        }
    }
    if bundle.current_proofs.len() == 2 && proof_peers != pair.clone().into_iter().collect() {
        return Err(arkret_wire::WireError::Protocol(
            "Contact current proofs do not cover the exact pair".to_owned(),
        ));
    }

    if let Some(attestations) = &bundle.glare_concurrency_attestations {
        let mut subjects = std::collections::BTreeSet::new();
        for attestation in attestations {
            let opposite = if attestation.subject_id == pair[0] {
                &pair[1]
            } else if attestation.subject_id == pair[1] {
                &pair[0]
            } else {
                return Err(arkret_wire::WireError::Protocol(
                    "Contact glare subject is outside the exact pair".to_owned(),
                ));
            };
            let Some(subject_account) = attestation.subject_id.as_account_id() else {
                return Err(arkret_wire::WireError::Protocol(
                    "Contact glare subject has no account Station authority".to_owned(),
                ));
            };
            if &attestation.peer_id != opposite
                || attestation.issuer_id != subject_account.station_id
                || !subjects.insert(attestation.subject_id.clone())
            {
                return Err(arkret_wire::WireError::Protocol(
                    "Contact glare attestations do not cover opposite directions".to_owned(),
                ));
            }
        }
        if subjects != pair.into_iter().collect() {
            return Err(arkret_wire::WireError::Protocol(
                "Contact glare attestations do not cover the exact pair".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(super) fn contact_round_participants(round: &ContactRound) -> [ActorId; 2] {
    match round {
        ContactRound::Normal {
            sorted_pair_member_ids,
            ..
        }
        | ContactRound::Glare {
            sorted_pair_member_ids,
            ..
        } => sorted_pair_member_ids.clone(),
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactScopeUpdatePayload {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    pub initial_contact_round_id: Hash,
    pub schema: ContactScopeUpdateSchema,
    pub peer: ContactPeer,
    pub contact_round_id: Hash,
    pub revision: u64,
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: EventId,
    pub granted_to_peer_scopes: Vec<ContactScope>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactOperationRejectReason {
    ContactIdempotencyConflict,
    ContactRoundConflict,
    ContactLineageConflict,
    ContactTerminal,
    ContactScopeStale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactOperationKind {
    Request,
    Response,
    Reject,
    ScopeUpdate,
    Tombstone,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation_kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactAcceptedResponseBody {
    Request {
        acceptance_receipt_digest: Hash,
    },
    Response {
        acceptance_receipt_digest: Hash,
        head_event_id: EventId,
        revision: u64,
    },
    Reject {
        acceptance_receipt_digest: Hash,
    },
    ScopeUpdate {
        head_event_id: EventId,
        revision: u64,
    },
    Tombstone {
        head_event_id: EventId,
        revision: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ContactFailedResponseBody {
    pub operation_kind: ContactOperationKind,
    pub reason_code: ContactOperationRejectReason,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactOperationResponseBody {
    Accepted {
        #[serde(flatten)]
        outcome: ContactAcceptedResponseBody,
    },
    Failed {
        #[serde(flatten)]
        outcome: ContactFailedResponseBody,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[allow(clippy::large_enum_variant)]
pub enum PeerContactSubmitRequestBody {
    Request {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        request_receipt: RequestAcceptanceReceipt,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
        introduction_evidence: ContactIntroductionEvidence,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        current_proof: Option<ContactCurrentProof>,
    },
    Response {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        response_receipt: NormalResponseAcceptanceReceipt,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        current_proof: Option<ContactCurrentProof>,
    },
    Reject {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        reject_receipt: RejectAcceptanceReceipt,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
    },
    ScopeUpdate {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        lineage: ContactLineage,
        current_proof: ContactCurrentProof,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
    },
    Tombstone {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        signed_event: Event,
        lineage: ContactLineage,
        current_proof: ContactCurrentProof,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
    },
    CurrentRefresh {
        requester: ContactPeer,
        trust_domain_id: arkret_wire::TrustDomainId,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        initial_contact_round_id: Option<Hash>,
        known_revision: u64,
        grant_event_refs: Vec<EventId>,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
    },
    GlareFinalize {
        contact_round_id: Hash,
        contact_round: ContactRound,
        request_receipts: [RequestAcceptanceReceipt; 2],
        remote_mirror_receipt: PeerContactMirrorReceipt,
        glare_concurrency_attestation: GlareConcurrencyAttestation,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct GlareConcurrencyAttestation {
    pub trust_domain_id: arkret_wire::TrustDomainId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub initial_contact_round_id: Option<Hash>,
    pub contact_round_id: Hash,
    pub revision: u64,
    #[serde(rename = "request_event_id")]
    pub request_event_ref: EventId,
    #[serde(rename = "subject_actor_id")]
    pub subject_id: ActorId,
    pub issuer_id: DidCoreId,
    #[serde(rename = "peer_actor_id")]
    pub peer_id: ActorId,
    pub request_receipt_digests: [Hash; 2],
    pub unconsumed_slot_checkpoint: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub observed_at: Timestamp,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

impl GlareConcurrencyAttestation {
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        canonical_signing_bytes_without_signature(
            self,
            "ak.contact.glare_concurrency_attestation.v1",
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum PeerContactAdmissionAttemptOutcome {
    Accepted,
    Duplicate,
    Deferred,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PeerContactMirrorReceipt {
    pub request_digest: Hash,
    #[serde(rename = "signed_event_id")]
    pub signed_event_ref: EventId,
    pub outcome: PeerContactAdmissionAttemptOutcome,
    pub recipient_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub received_at: Timestamp,
    pub issuer_id: DidCoreId,
    #[serde(deserialize_with = "deserialize_contact_signature")]
    pub signature: DetachedObjectSignature,
}

impl PeerContactControlReceipt {
    pub fn sign_with(
        request_kind: PeerContactControlKind,
        request_digest: Hash,
        outcome: PeerContactAdmissionAttemptOutcome,
        control_material_digest: Option<Hash>,
        (recipient_id, received_at, issuer_id): (DidCoreId, Timestamp, DidCoreId),
        sign: impl FnOnce(&[u8]) -> arkret_wire::Result<DetachedObjectSignature>,
    ) -> arkret_wire::Result<Self> {
        #[derive(Serialize)]
        struct Body<'a> {
            request_kind: &'a PeerContactControlKind,
            request_digest: &'a Hash,
            outcome: PeerContactAdmissionAttemptOutcome,
            #[serde(skip_serializing_if = "Option::is_none")]
            control_material_digest: Option<&'a Hash>,
            recipient_id: &'a DidCoreId,
            #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
            received_at: Timestamp,
            issuer_id: &'a DidCoreId,
        }
        let bytes = contact_signature_bytes(
            "ak.peer_contact.control_receipt.v1",
            &Body {
                request_kind: &request_kind,
                request_digest: &request_digest,
                outcome,
                control_material_digest: control_material_digest.as_ref(),
                recipient_id: &recipient_id,
                received_at,
                issuer_id: &issuer_id,
            },
        )?;
        let signature = sign(&bytes)?;
        validate_contact_signature(&signature)?;
        Ok(Self {
            request_kind,
            request_digest,
            outcome,
            control_material_digest,
            recipient_id,
            received_at,
            issuer_id,
            signature,
        })
    }
}
