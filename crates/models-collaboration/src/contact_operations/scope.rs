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
    pub contact_round_digest: Hash,
    pub contact_round: ContactRound,
    pub request_receipts: Vec<RequestAcceptanceReceipt>,
    pub normal_response_receipt: NormalResponseAcceptanceReceipt,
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
    pub contact_round_digest: Hash,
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
    pub contact_round_digest: Hash,
    pub contact_round: ContactRound,
    pub request_receipts: Vec<RequestAcceptanceReceipt>,
    pub normal_response_receipt: NormalResponseAcceptanceReceipt,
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

    Ok(())
}

pub(super) fn contact_round_participants(round: &ContactRound) -> [ActorId; 2] {
    match round {
        ContactRound::Normal {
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
    pub initial_contact_round_digest: Hash,
    pub schema: ContactScopeUpdateSchema,
    pub peer: ContactPeer,
    pub contact_round_digest: Hash,
    pub revision: u64,
    #[serde(rename = "predecessor_event_id")]
    pub predecessor_event_ref: EventId,
    pub granted_to_peer_scopes: Vec<ContactScope>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactOperationRejectReason {
    ContactRoundConflict,
    ContactTerminal,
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

/// `contact-operations.schema.json#/$defs/contact_request_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactRequestResponseBody {
    Accepted {
        acceptance_receipt_digest: Hash,
    },
    Failed {
        reason_code: ContactOperationRejectReason,
    },
}

/// `contact-operations.schema.json#/$defs/contact_respond_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactRespondResponseBody {
    Accepted {
        acceptance_receipt_digest: Hash,
        head_event_id: EventId,
        revision: u64,
    },
    Failed {
        reason_code: ContactOperationRejectReason,
    },
}

/// `contact-operations.schema.json#/$defs/contact_reject_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactRejectResponseBody {
    Accepted {
        acceptance_receipt_digest: Hash,
    },
    Failed {
        reason_code: ContactOperationRejectReason,
    },
}

/// `contact-operations.schema.json#/$defs/contact_scope_update_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactScopeUpdateResponseBody {
    Accepted {
        head_event_id: EventId,
        revision: u64,
    },
    Failed {
        reason_code: ContactOperationRejectReason,
    },
}

/// `contact-operations.schema.json#/$defs/contact_tombstone_response_body`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ContactTombstoneResponseBody {
    Accepted {
        head_event_id: EventId,
        revision: u64,
    },
    Failed {
        reason_code: ContactOperationRejectReason,
    },
}

/// Locally tagged projection used by a command dispatcher after route-specific decoding.
/// It can be emitted to an idempotency store, but cannot be decoded without its route.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum ContactAcceptedProjection {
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

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ContactCommandOutcome {
    Accepted {
        #[serde(flatten)]
        outcome: ContactAcceptedProjection,
    },
    Failed {
        reason_code: ContactOperationRejectReason,
    },
}

macro_rules! contact_route {
    ($body:ident, $variant:ident, $($field:ident),+) => {
        impl From<$body> for ContactCommandOutcome {
            fn from(value: $body) -> Self {
                match value {
                    $body::Accepted { $($field),+ } => Self::Accepted {
                        outcome: ContactAcceptedProjection::$variant { $($field),+ },
                    },
                    $body::Failed { reason_code } => Self::Failed { reason_code },
                }
            }
        }

        impl TryFrom<ContactCommandOutcome> for $body {
            type Error = arkret_wire::WireError;
            fn try_from(value: ContactCommandOutcome) -> arkret_wire::Result<Self> {
                match value {
                    ContactCommandOutcome::Accepted {
                        outcome: ContactAcceptedProjection::$variant { $($field),+ },
                    } => Ok(Self::Accepted { $($field),+ }),
                    ContactCommandOutcome::Failed { reason_code } => Ok(Self::Failed { reason_code }),
                    _ => Err(arkret_wire::WireError::Protocol("Contact response differs from its route".into())),
                }
            }
        }
    };
}

contact_route!(
    ContactRequestResponseBody,
    Request,
    acceptance_receipt_digest
);
contact_route!(
    ContactRespondResponseBody,
    Response,
    acceptance_receipt_digest,
    head_event_id,
    revision
);
contact_route!(ContactRejectResponseBody, Reject, acceptance_receipt_digest);
contact_route!(
    ContactScopeUpdateResponseBody,
    ScopeUpdate,
    head_event_id,
    revision
);
contact_route!(
    ContactTombstoneResponseBody,
    Tombstone,
    head_event_id,
    revision
);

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
        initial_contact_round_digest: Option<Hash>,
        known_revision: u64,
        grant_event_ids: Vec<EventId>,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        contact_address: PeerContactAddress,
    },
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
            arkret_wire::DomainSeparationId::PEER_CONTACT_CONTROL_RECEIPT_V1,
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

#[cfg(test)]
#[test]
fn contact_route_decodes_only_its_own_closed_status_branches() {
    use serde_json::json;
    let digest = format!("sha256:{}", "ab".repeat(32));
    let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
    let receipt = json!({"status":"accepted","acceptance_receipt_digest":digest});
    let head = json!({"status":"accepted","head_event_id":id,"revision":1});
    let both = json!({"status":"accepted","acceptance_receipt_digest":digest,"head_event_id":id,"revision":1});
    let failed = json!({"status":"failed","reason_code":"contact_round_conflict"});
    macro_rules! check {
        ($route:ty, $accepted:expr, $mixed:expr) => {{
            for reason in ["contact_idempotency_conflict", "contact_lineage_conflict", "contact_scope_stale"] {
                let invalid = json!({"status":"failed","reason_code":reason});
                assert!(serde_json::from_value::<$route>(invalid).is_err());
            }
            let terminal = json!({"status":"failed","reason_code":"contact_terminal"});
            for row in [&$accepted, &failed, &terminal] {
                let response = serde_json::from_value::<$route>(row.clone()).unwrap();
                let local: ContactCommandOutcome = response.clone().into();
                assert_eq!(&serde_json::to_value(&local).unwrap(), row);
                assert_eq!(<$route>::try_from(local).unwrap(), response);
                let mut echo = row.clone();
                echo["operation_kind"] = json!("request");
                assert!(serde_json::from_value::<$route>(echo).is_err());
            }
            assert!(serde_json::from_value::<$route>($mixed.clone()).is_err());
            let mut mixed = $accepted.clone();
            mixed["reason_code"] = failed["reason_code"].clone();
            assert!(serde_json::from_value::<$route>(mixed).is_err());
        }};
    }
    check!(ContactRequestResponseBody, receipt, both);
    check!(ContactRejectResponseBody, receipt, both);
    check!(ContactRespondResponseBody, both, receipt);
    check!(ContactScopeUpdateResponseBody, head, both);
    check!(ContactTombstoneResponseBody, head, both);
}
