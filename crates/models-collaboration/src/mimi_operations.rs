//! MIMI interoperability moderation and consent facade.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use arkret_canonical::Timestamp;
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, ActorId, AuditReasonText, ConsentId, DidCoreId, EventAdmissionSubmission, EventId,
    EventKind, Hash, MimiRoomUri, MlsGroupId, NonEmptyString, PayloadProof, ProfileId,
    ProofContextId, Result, SchemaId, ServiceOperationId, StrandId, UnsignedPayloadProof,
    WireError, canonical, event_kind_str,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::objects::mimi::{
    MimiConsentPurpose, MimiDelivery, MimiDeliveryStatus, MimiFailure, MimiIdentifier,
    MimiIdentifierMatch, MimiNotification, MimiNotificationRouting, MimiOhttpContext,
    MimiRoomUpdate,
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
    #[serde(rename = "room_state_event_id")]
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
    pub expires_at: Option<Timestamp>,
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
        self.unsigned_proof_binding_bytes(&consent_metadata(proof, self.payload_digest()?)?)
    }

    /// Construct the signing preimage before a signature exists.
    pub fn unsigned_proof_binding_bytes(&self, proof: &UnsignedPayloadProof) -> Result<Vec<u8>> {
        mimi_proof_binding_bytes(
            ProofContextId::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1,
            ServiceOperationId::PEER_MIMI_CONSENT_COMMAND_REQUEST_V1,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<AuditReasonText>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    pub signature: PayloadProof,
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
        let payload: arkret_models_kernel::events_payloads::consent::ConsentReplacePayload =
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
        use arkret_models_kernel::events_payloads::consent::{ConsentPeer, ConsentReplacePayload};
        self.validate_consent_event()?;
        let payload: ConsentReplacePayload =
            serde_json::from_value(serde_json::to_value(&self.consent_event.event.payload)?)?;
        let ConsentPeer::Actor { actor_id } = &payload.peer;
        if actor_id != peer || current.is_some_and(|row| &row.selector.peer_id != peer) {
            return Err(WireError::Protocol(
                "MIMI replacement names a different exact peer".into(),
            ));
        }
        let expected = current.map(|row| row.revision.commit_id.clone());
        if payload.expected_commit_id != expected {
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
        self.unsigned_signature_binding_bytes(&consent_metadata(
            &self.signature,
            self.payload_digest()?,
        )?)
    }

    /// Bind unsigned proof metadata before finalizing the request signature.
    pub fn unsigned_signature_binding_bytes(
        &self,
        proof: &UnsignedPayloadProof,
    ) -> Result<Vec<u8>> {
        mimi_proof_binding_bytes(
            ProofContextId::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1,
            ServiceOperationId::PEER_MIMI_CONSENT_COMMAND_UPDATE_V1,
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

// MIMI §5.1 transmits only signer metadata and the raw signature. The
// receiving Station computes the digest over the unsigned request itself.
fn consent_metadata(proof: &PayloadProof, digest: Hash) -> Result<UnsignedPayloadProof> {
    if proof.payload_digest.is_some()
        || proof.jws.is_some()
        || proof.proof_purpose.is_some()
        || !proof
            .signature
            .as_deref()
            .is_some_and(arkret_wire::is_raw_ed25519_signature)
    {
        return Err(WireError::Protocol("invalid MIMI consent signature".into()));
    }
    proof.validate_production()?;
    Ok(proof.unsigned_with_digest(digest))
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
    let binding = arkret_wire::service_operation_proof_binding_bytes(
        context,
        operation_id,
        issuer,
        targets,
        payload_digest,
        proof,
    )?;
    let mut transcript = context.as_bytes().to_vec();
    transcript.push(b'\n');
    transcript.extend(binding);
    Ok(transcript)
}

#[cfg(test)]
mod tests;

fn deserialize_mimi_bundles<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<arkret_wire::EndpointAuthBundleEntry>, D::Error> {
    let entries = Vec::<arkret_wire::EndpointAuthBundleEntry>::deserialize(de)?;
    let [entry] = entries.as_slice() else {
        return Err(serde::de::Error::custom(
            "expected exactly one MIMI endpoint certificate bundle",
        ));
    };
    entry
        .validate_content_address()
        .map_err(serde::de::Error::custom)?;
    Ok(entries)
}

fn deserialize_mimi_resolutions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<arkret_models_identity::AuthenticatedServiceResolution>, D::Error> {
    let rows = Vec::deserialize(deserializer)?;
    if !(1..=2).contains(&rows.len()) {
        return Err(serde::de::Error::custom(
            "MIMI service_resolutions requires one or two entries",
        ));
    }
    Ok(rows)
}

impl MimiSubmitMessageRequestBody {
    /// Verify all bindings which depend only on the signed original and the two Stations.
    pub fn validate_for_stations(&self, source: &DidCoreId, governor: &DidCoreId) -> Result<()> {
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
        ) {
            return Err(invalid("MIMI requires an allowed participant-signed Event"));
        }
        let sender_actor_id = event.actual_signer();
        let _proof = event
            .producer_proof
            .as_ref()
            .ok_or_else(|| invalid("missing MIMI Event proof"))?;
        let remote = source != governor;
        if let Some(account) = sender_actor_id.as_account_id() {
            if &account.station_id != source {
                return Err(invalid("MIMI source differs from the producer Station"));
            }
        } else if remote || sender_actor_id.as_realm_actor_id().is_none() {
            return Err(invalid("MIMI Realm Device requires its local governor"));
        }
        if self.producer_device_evidence.is_some() && self.producer_agent_evidence.is_some() {
            return Err(invalid(
                "MIMI request cannot carry both device and agent producer evidence",
            ));
        }
        if !remote
            && (self.producer_device_evidence.is_some() || self.producer_agent_evidence.is_some())
        {
            return Err(invalid(
                "same-Station MIMI request must omit cross-Station producer evidence",
            ));
        }
        if remote
            && self.producer_device_evidence.is_none()
            && self.producer_agent_evidence.is_none()
        {
            return Err(invalid(
                "cross-Station MIMI request requires producer evidence",
            ));
        }
        if !remote && !self.endpoint_auth_bundles.is_empty() {
            return Err(invalid("unexpected local endpoint bundle"));
        }
        if remote {
            let required = self
                .producer_device_evidence
                .as_ref()
                .map(|e| &e.endpoint_liveness_attestation.endpoint_bundle_id)
                .or_else(|| {
                    self.producer_agent_evidence
                        .as_ref()
                        .map(|e| &e.endpoint_bundle_id)
                })
                .ok_or_else(|| invalid("missing user endpoint reference"))?;
            if !self.endpoint_auth_bundles.is_empty() {
                arkret_wire::validate_endpoint_auth_dictionary(
                    &self.endpoint_auth_bundles,
                    [required],
                )?;
            }
            let producer =
                arkret_models_kernel::authority_commit::validate_producer_device_evidence_presence(
                    event,
                    self.producer_device_evidence.as_ref(),
                )?;
            if let (Some(device), Some(evidence)) =
                (producer, self.producer_device_evidence.as_ref())
            {
                if let Some(entry) = self
                    .endpoint_auth_bundles
                    .iter()
                    .find(|entry| &entry.endpoint_bundle_id == required)
                {
                    evidence.validate_bundle_binding(
                        entry,
                        &device.account_id,
                        &device.device_id,
                        &self.service_resolutions,
                    )?;
                } else {
                    evidence.validate_binding(
                        &device.account_id,
                        &device.device_id,
                        &self.service_resolutions,
                    )?;
                }
            }
        }
        if self.service_resolutions.iter().any(|r| {
            r.service_kind != "station"
                || &r.service_id != source
                || arkret_wire::project_did_to_core_id(&r.normalized_did_document.id)
                    .as_ref()
                    .ok()
                    != Some(source)
        }) || self
            .content_backup_source
            .as_ref()
            .is_some_and(|s| &s.attestation.destination_service_id != governor)
            || self.producer_device_evidence.is_some() == self.service_resolutions.is_empty()
        {
            return Err(invalid(
                "MIMI forwarding evidence differs from the authenticated Station pair",
            ));
        }
        let sources = self.content_backup_source.as_slice();
        arkret_models_kernel::authority_commit::validate_resolution_order(
            sources,
            self.producer_device_evidence.as_ref(),
            &self.service_resolutions,
        )?;
        if remote {
            arkret_models_kernel::content_history::validate_backup_source_candidates(
                &[event],
                Some(sources),
                &self.service_resolutions,
            )?;
        }
        let is_device = self.producer_agent_evidence.is_none();
        let slot = event
            .payload
            .get("encrypted_content")
            .or_else(|| event.payload.get("encrypted_payload"));
        if self.content_backup_source.is_some() != (remote && is_device && slot.is_some())
            || (event.payload.contains_key("encrypted_metadata") && slot.is_none())
        {
            return Err(invalid(
                "MIMI encrypted slot carriers differ from the original",
            ));
        }
        if slot.is_some()
            && self.mls_group_id.as_ref() != Some(&event.scope_ref.canonical_mls_group_id()?)
        {
            return Err(invalid(
                "MIMI mls_group_id differs from the original encrypted slot",
            ));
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
    #[serde(rename = "mapped_event_id")]
    pub arkret_event_id: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    pub accepted_at: Option<Timestamp>,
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
    if receipt.get("context").is_some() {
        return Err(WireError::Protocol("reserved MIMI receipt context".into()));
    }
    receipt["context"] =
        Value::String(ProofContextId::MIMI_CONTENT_MAPPING_RECEIPT_PROOF_V1.into());
    Ok(canonical::canonical_json_bytes(&receipt)?)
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

/// Closed request for `ak.open.mimi.identifier.read.lookup.v1`.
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

impl MimiIdentifierQueryRequestBody {
    pub fn validate(&self) -> Result<()> {
        if !(1..=1000).contains(&self.identifiers.len()) {
            return Err(WireError::Protocol(
                "MIMI identifier query requires 1..=1000 identifiers".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Closed request for `ak.peer.mimi.media.command.proxy_download.v1`.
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
// Operation `ak.peer.mimi.media.command.proxy_download.v1`. `download_ref` is the
// provider's own opaque handle; the SDK never interprets it as a URL or as a
// typed Arkret identifier.
// Field declaration order is byte-for-byte the properties order of
// mimi-operations.schema.json#/$defs/mimi_proxy_download_response_body.

#[cfg(test)]
mod mimi_relay_tests;

include!("generated/mimi_operations_contracts.rs");
