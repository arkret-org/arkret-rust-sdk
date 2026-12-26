//! Invite addressing and private delivery wire helpers.
//!
//! These types mirror the active v1 schemas:
//! `principal-locator.schema.json`, `invite-delivery-request.schema.json`,
//! and `invite-receive-policy.schema.json`.

use arkret_canonical::Timestamp;
use arkret_canonical::serde_helpers::deserialize_non_null_optional;
use arkret_models_identity::handle::Handle;
use arkret_models_identity::{HandleClaim, RouteAssistance, ServiceResolutionCarrier};
use arkret_wire::event_envelope::Event;
use arkret_wire::serde_helpers::{canonical_timestamp, optional_canonical_timestamp};
use arkret_wire::{
    AccountId, ActorId, BlobRef, DidCoreId, EventId, Hash, InviteId, InviteLocatorId,
    InviteReceiveAction, RealmId, Result, SchemaId, StreamCommit, StreamRef, UnknownInviteAction,
    WireError,
};
use serde::{Deserialize, Serialize};

pub use super::holder_quarantine::*;
use super::realm_join_intake::{RealmJoinCandidate, validate_authority_locator_hints};

pub const INVITE_RECIPIENT_SERVICE_KIND_STATION: &str = "station";
pub const INVITE_LOCATOR_RESOLVE_PATH: &str = "_arkret/open/invite-locators/resolve";
pub const INVITE_LOCATOR_ISSUE_PATH: &str = "_arkret/self/invite-locators";
pub const INVITE_LOCATOR_REVOKE_PATH: &str = "_arkret/self/invite-locators/revoke";
pub const INVITE_LOCATOR_DEFAULT_TTL_MS: u64 = 900_000;
pub const INVITE_LOCATOR_MIN_TTL_MS: u64 = 60_000;
pub const INVITE_LOCATOR_MAX_TTL_MS: u64 = 3_600_000;

fn validate_locator_token_shape(value: &str) -> bool {
    (32..=512).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteLocatorResolveRequestBody {
    pub locator_token: String,
}

impl std::fmt::Debug for InviteLocatorResolveRequestBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteLocatorResolveRequestBody")
            .finish_non_exhaustive()
    }
}

impl InviteLocatorResolveRequestBody {
    pub fn new(locator_token: impl Into<String>) -> Self {
        Self {
            locator_token: locator_token.into(),
        }
    }

    pub fn validate_minimal(&self) -> Result<()> {
        if !validate_locator_token_shape(&self.locator_token) {
            return Err(WireError::Protocol(
                "invite locator token must be base64url and carry at least 192-bit entropy"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteLocatorIssueRequestBody {
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    #[serde(rename = "single_use")]
    pub one_time_use: Option<bool>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_hint: Option<Option<PrincipalLocatorDisplayHint>>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub replaces_locator_id: Option<InviteLocatorId>,
}

impl InviteLocatorIssueRequestBody {
    pub fn effective_ttl_ms(&self) -> u64 {
        self.ttl_ms.unwrap_or(INVITE_LOCATOR_DEFAULT_TTL_MS)
    }

    pub fn validate_minimal(&self) -> Result<()> {
        let ttl = self.effective_ttl_ms();
        if !(INVITE_LOCATOR_MIN_TTL_MS..=INVITE_LOCATOR_MAX_TTL_MS).contains(&ttl) {
            return Err(WireError::Protocol(
                "invite locator ttl_ms must be between 60000 and 3600000".to_owned(),
            ));
        }
        if self.replaces_locator_id.is_none() && matches!(self.display_hint, Some(None)) {
            return Err(WireError::Protocol(
                "only replacement may clear display_hint".into(),
            ));
        }
        if let Some(Some(display_hint)) = &self.display_hint {
            display_hint.validate_minimal()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteLocatorRevokeRequestBody {
    pub locator_id: InviteLocatorId,
}

impl InviteLocatorRevokeRequestBody {
    pub fn validate_minimal(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteLocatorIssueResponseBody {
    pub locator_id: InviteLocatorId,
    pub locator_token: String,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(rename = "single_use")]
    pub one_time_use: bool,
}

impl std::fmt::Debug for InviteLocatorIssueResponseBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteLocatorIssueResponseBody")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteLocatorRevokeResponseBody {
    pub locator_id: InviteLocatorId,
    #[serde(with = "canonical_timestamp")]
    pub revoked_at: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum InviteLocatorListState {
    Active,
    ConsumedRevocable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteLocatorListEntry {
    pub locator_id: InviteLocatorId,
    #[serde(with = "canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    pub single_use: bool,
    pub state: InviteLocatorListState,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_hint: Option<PrincipalLocatorDisplayHint>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteLocatorListResponseBody {
    pub locators: Vec<InviteLocatorListEntry>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl InviteLocatorListResponseBody {
    pub fn validate(&self, limit: u32) -> Result<()> {
        arkret_wire::cursor::validate_page_boundary(
            self.locators.len(),
            64,
            self.has_more,
            self.next_cursor.as_deref(),
        )?;
        if !(1..=64).contains(&limit)
            || self.locators.len() > limit as usize
            || (self.has_more && self.locators.is_empty())
        {
            return Err(WireError::Protocol("invalid locator page boundary".into()));
        }
        let mut previous = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut active = 0;
        for row in &self.locators {
            let key = (row.expires_at, row.locator_id.as_str());
            if previous.is_some_and(|last| key <= last)
                || !seen.insert(key.1)
                || row.issued_at >= row.expires_at
                || (!row.single_use && row.state == InviteLocatorListState::ConsumedRevocable)
            {
                return Err(WireError::Protocol("invalid manageable locator".into()));
            }
            previous = Some(key);
            if let Some(hint) = &row.display_hint {
                hint.validate_minimal()?;
            }
            if row.state == InviteLocatorListState::Active {
                active += 1;
                if active > 16 {
                    return Err(WireError::Protocol("locator quota exceeded".into()));
                }
            }
        }
        arkret_wire::cursor::validate_self_read_page_bytes(self)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteAddress {
    pub account_id: AccountId,
}
impl InviteAddress {
    pub fn station(subject_id: DidCoreId, recipient_id: DidCoreId) -> Self {
        Self {
            account_id: AccountId::new(subject_id, recipient_id),
        }
    }
    pub fn validate(&self) -> Result<()> {
        self.account_id.validate()
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PrincipalLocator {
    pub schema: String,
    pub account_id: AccountId,
    pub service_resolution: ServiceResolutionCarrier,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub route_assistance: Option<RouteAssistance>,
    #[serde(with = "canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    pub locator_ref_digest: Hash,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_hint: Option<PrincipalLocatorDisplayHint>,
    pub proofs: Vec<PrincipalLocatorProof>,
}

impl std::fmt::Debug for PrincipalLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrincipalLocator").finish_non_exhaustive()
    }
}

impl PrincipalLocator {
    pub const SCHEMA: &'static str = SchemaId::PRINCIPAL_LOCATOR_V1;

    pub fn payload_digest(&self) -> Result<Hash> {
        let unsigned = arkret_canonical::unsigned_value(self, &["proofs"])?;
        Hash::new(arkret_canonical::canonical_sha256(&unsigned)?).map_err(Into::into)
    }

    /// The registered locator transcript. Proof purpose selects the permitted
    /// controller; it does not replace the context-separated signed binding.
    pub fn proof_signing_bytes(&self, proof: &DetachedPayloadProof) -> Result<Vec<u8>> {
        let payload_digest = self.payload_digest()?;
        if proof.payload_digest.as_ref() != Some(&payload_digest) || proof.proof_purpose.is_some() {
            return Err(WireError::Protocol(
                "principal locator proof payload digest mismatch".to_owned(),
            ));
        }
        let mut binding = serde_json::json!({
            "context": arkret_wire::ProofContextId::PRINCIPAL_LOCATOR_PROOF_V1,
            "payload_digest": payload_digest,
            "account_id": self.account_id,
            "verification_method": proof.verification_method,
            "created_at": arkret_canonical::format_timestamp_canonical(proof.created_at),
        });
        if let Some(domain) = &proof.domain {
            binding["domain"] = serde_json::json!(domain);
        }
        if let Some(audience) = &proof.audience {
            binding["audience"] = serde_json::to_value(audience)?;
        }
        arkret_wire::native_signing_bytes(
            arkret_wire::ProofContextId::PRINCIPAL_LOCATOR_PROOF_V1,
            &binding,
        )
    }

    /// Private delivery reference, including every proof. The caller must
    /// verify the issuing Station and time window before using this value.
    pub fn delivery_reference(&self) -> Result<Hash> {
        self.validate_minimal()?;
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    pub fn invite_address(&self) -> InviteAddress {
        InviteAddress {
            account_id: self.account_id.clone(),
        }
    }

    pub fn validate_minimal(&self) -> Result<()> {
        if self.schema != SchemaId::PRINCIPAL_LOCATOR_V1 {
            return Err(WireError::Protocol(
                "principal_locator.schema mismatch".to_owned(),
            ));
        }
        validate_service_resolution_carrier(&self.account_id.station_id, &self.service_resolution)?;
        if let Some(route_assistance) = &self.route_assistance {
            route_assistance.validate_shape()?;
        }
        if self.expires_at <= self.issued_at {
            return Err(WireError::Protocol(
                "principal_locator.expires_at MUST be after issued_at".to_owned(),
            ));
        }
        if !self.proofs.iter().any(|proof| {
            proof.proof_purpose == PrincipalLocatorProofPurpose::RecipientServiceAcceptance
        }) {
            return Err(WireError::Protocol(
                "principal_locator.proofs MUST include recipient_service_acceptance".to_owned(),
            ));
        }
        self.account_id.validate()?;
        if let Some(hint) = &self.display_hint {
            hint.validate_minimal()?;
        }
        let digest = self.payload_digest()?;
        for entry in &self.proofs {
            let proof = &entry.proof;
            if proof.proof_purpose.is_some()
                || proof.payload_digest.as_ref() != Some(&digest)
                || proof.created_at < self.issued_at
                || proof.created_at >= self.expires_at
                || !proof
                    .signature
                    .as_deref()
                    .is_some_and(arkret_wire::is_raw_ed25519_signature)
            {
                return Err(WireError::Protocol(
                    "invalid principal locator proof".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_service_resolution_carrier(
    expected_service_id: &DidCoreId,
    carrier: &ServiceResolutionCarrier,
) -> Result<()> {
    if let ServiceResolutionCarrier::Inline { inline } = carrier
        && &inline.service_id != expected_service_id
    {
        return Err(WireError::Protocol(
            "service_resolution inline record does not match recipient_id".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PrincipalLocatorDisplayHint {
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name_hint: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub avatar_blob_ref: Option<BlobRef>,
}

impl PrincipalLocatorDisplayHint {
    pub fn validate_minimal(&self) -> Result<()> {
        if self
            .display_name_hint
            .as_ref()
            .is_some_and(|value| value.chars().count() > 128)
        {
            return Err(WireError::Protocol(
                "invite locator display_name_hint must not exceed 128 characters".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum PrincipalLocatorProofPurpose {
    RecipientServiceAcceptance,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PrincipalLocatorProof {
    pub proof_purpose: PrincipalLocatorProofPurpose,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub proof: DetachedPayloadProof,
}

pub use arkret_models_identity::proof::DetachedPayloadProof;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum IntroductionEvidence {
    LocatorRef {
        principal_locator: PrincipalLocator,
    },
    ConsentGrant {
        #[serde(rename = "consent_grant_event_id")]
        consent_grant_ref: EventId,
    },
    SharedRealm {
        realm_id: RealmId,
        #[serde(rename = "inviter_member_event_id")]
        inviter_member_ref: EventId,
        #[serde(rename = "invitee_member_event_id")]
        invitee_member_ref: EventId,
    },
    HandleClaim {
        handle: Handle,
        handle_claim: Box<HandleClaim>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_by: Option<DidCoreId>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "optional_canonical_timestamp"
        )]
        resolved_at: Option<Timestamp>,
    },
    ExplicitAddress,
}

impl IntroductionEvidence {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::LocatorRef { .. } => "locator_ref",
            Self::ConsentGrant { .. } => "consent_grant",
            Self::SharedRealm { .. } => "shared_realm",
            Self::HandleClaim { .. } => "handle_claim",
            Self::ExplicitAddress => "explicit_address",
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum InviteDeliveryEvidence {
    LocatorRef {
        principal_locator_digest: Hash,
    },
    ConsentGrant {
        #[serde(rename = "consent_grant_event_id")]
        consent_grant_ref: EventId,
    },
    SharedRealm {
        realm_id: RealmId,
        #[serde(rename = "inviter_member_event_id")]
        inviter_member_ref: EventId,
        #[serde(rename = "invitee_member_event_id")]
        invitee_member_ref: EventId,
    },
    HandleClaim {
        handle: Handle,
        handle_claim: Box<HandleClaim>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_by: Option<DidCoreId>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "optional_canonical_timestamp"
        )]
        resolved_at: Option<Timestamp>,
    },
    ExplicitAddress,
}

impl InviteDeliveryEvidence {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::LocatorRef { .. } => "locator_ref",
            Self::ConsentGrant { .. } => "consent_grant",
            Self::SharedRealm { .. } => "shared_realm",
            Self::HandleClaim { .. } => "handle_claim",
            Self::ExplicitAddress => "explicit_address",
        }
    }
}

impl std::fmt::Debug for InviteDeliveryEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteDeliveryEvidence")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl IntroductionEvidence {
    /// Project the self-only first-hop material onto the exact peer commitment.
    pub fn delivery_evidence(&self) -> Result<InviteDeliveryEvidence> {
        use InviteDeliveryEvidence as Delivery;
        Ok(match self {
            Self::LocatorRef { principal_locator } => Delivery::LocatorRef {
                principal_locator_digest: principal_locator.delivery_reference()?,
            },
            Self::ConsentGrant { consent_grant_ref } => Delivery::ConsentGrant {
                consent_grant_ref: consent_grant_ref.clone(),
            },
            Self::SharedRealm {
                realm_id,
                inviter_member_ref,
                invitee_member_ref,
            } => Delivery::SharedRealm {
                realm_id: realm_id.clone(),
                inviter_member_ref: inviter_member_ref.clone(),
                invitee_member_ref: invitee_member_ref.clone(),
            },
            Self::HandleClaim {
                handle,
                handle_claim,
                resolved_by,
                resolved_at,
            } => Delivery::HandleClaim {
                handle: handle.clone(),
                handle_claim: handle_claim.clone(),
                resolved_by: resolved_by.clone(),
                resolved_at: *resolved_at,
            },
            Self::ExplicitAddress => Delivery::ExplicitAddress,
        })
    }

    pub fn delivery_digest(&self) -> Result<Hash> {
        Ok(Hash::new(arkret_canonical::canonical_sha256(
            &self.delivery_evidence()?,
        )?)?)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfInviteDispatchRequestBody {
    pub schema: String,
    pub invite_address: InviteAddress,
    pub introduction_evidence: IntroductionEvidence,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub signed_invite_event: Option<Event>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub invite_id: Option<InviteId>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub service_resolution: Option<ServiceResolutionCarrier>,
}

impl SelfInviteDispatchRequestBody {
    pub fn validate_minimal(&self) -> Result<()> {
        if self.schema != SchemaId::INVITE_DELIVERY_REQUEST_V1 {
            return Err(WireError::Protocol(
                "invite_delivery_request.schema mismatch".to_owned(),
            ));
        }
        if let IntroductionEvidence::LocatorRef { principal_locator } = &self.introduction_evidence
        {
            principal_locator.validate_minimal()?;
            if self.service_resolution.is_some()
                || principal_locator.account_id != self.invite_address.account_id
            {
                return Err(WireError::Protocol(
                    "locator address or route mismatch".into(),
                ));
            }
        } else if let Some(route) = &self.service_resolution {
            validate_service_resolution_carrier(&self.invite_address.account_id.station_id, route)?;
        }
        match (&self.invite_id, &self.signed_invite_event) {
            (Some(_), None) => {}
            (None, Some(event)) if event.kind == arkret_wire::EventKind::InviteCreate => {
                let suite = event.event_id.digest_suite_code().digest_suite();
                event.verify_event_id_matches_content_with_digest_suite(suite)?;
                event.verify_producer_proof_self_consistency(suite)?;
                let digest = self.introduction_evidence.delivery_digest()?;
                if event.payload.get("invitee_account_id")
                    != Some(&serde_json::to_value(&self.invite_address.account_id)?)
                    || event
                        .payload
                        .get("introduction_evidence_digest")
                        .and_then(serde_json::Value::as_str)
                        != Some(digest.as_str())
                {
                    return Err(WireError::Protocol(
                        "invite target or evidence differs from the signed event".into(),
                    ));
                }
            }
            _ => {
                return Err(WireError::Protocol(
                    "provide exactly one invite ID or signed invitation".into(),
                ));
            }
        }
        self.invite_address.validate()
    }
}

impl InviteDeliveryRequestBody {
    pub fn new(
        invite_event: Event,
        invite_commit: StreamCommit,
        producer_signer_fact: crate::authority_commit::AccountDeviceHistoricalSignerFact,
        authority_locator_hints: Vec<RealmJoinCandidate>,
        invite_address: InviteAddress,
        introduction_evidence: InviteDeliveryEvidence,
        endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    ) -> Result<Self> {
        let request = Self {
            schema: SchemaId::INVITE_DELIVERY_REQUEST_V1.to_owned(),
            invite_event,
            invite_commit,
            producer_signer_fact,
            authority_locator_hints,
            invite_address,
            introduction_evidence,
            endpoint_auth_bundles,
        };
        request.validate_for_submission()?;
        Ok(request)
    }

    /// Validate the exact directed Human invite notification.
    /// This does not verify the Event signature or authenticate governance authority.
    pub fn validate_for_submission(&self) -> Result<()> {
        self.validate_minimal()?;
        self.inviter_endpoint_bundle()?;
        if self.invite_event.kind != arkret_wire::EventKind::InviteCreate {
            return Err(WireError::Protocol(
                "invite delivery requires the original Invite create Event".into(),
            ));
        }
        let digest = arkret_canonical::canonical_sha256(&self.introduction_evidence)?;
        if self.invite_event.payload.get("invitee_account_id")
            != Some(&serde_json::to_value(&self.invite_address.account_id)?)
            || self
                .invite_event
                .payload
                .get("introduction_evidence_digest")
                .and_then(serde_json::Value::as_str)
                != Some(digest.as_str())
        {
            return Err(WireError::Protocol(
                "invite delivery differs from the original signed commitment".into(),
            ));
        }
        let suite = arkret_canonical::canonical::digest_suite(
            self.invite_event.event_id.digest_suite_code().as_str(),
        )?;
        crate::authority_commit::validate_new_account_device_admission_fact(
            &self.invite_event,
            Some(&self.producer_signer_fact),
            suite,
        )
    }

    /// Directed delivery always carries the sole original, even on a cache hit.
    pub fn inviter_endpoint_bundle(&self) -> Result<&arkret_wire::EndpointAuthBundleEntry> {
        let [entry] = self.endpoint_auth_bundles.as_slice() else {
            return Err(WireError::Protocol(
                "invite delivery requires one original endpoint bundle".into(),
            ));
        };
        if entry.endpoint_bundle_ref != self.producer_signer_fact.endpoint_bundle_ref {
            return Err(WireError::Protocol(
                "invite endpoint bundle does not match the signer fact".into(),
            ));
        }
        entry.validate_content_address()?;
        Ok(entry)
    }

    /// Wire-local checks that need no key material: the schema discriminator,
    /// the Realm-stream `invite_commit` addressing
    /// exactly `invite_event`, the locator-hint array contract, and the invite
    /// address carrier. Signature, governance authority and producer proof
    /// verification remain the receiver's responsibility.
    pub fn validate_minimal(&self) -> Result<()> {
        if self.schema != SchemaId::INVITE_DELIVERY_REQUEST_V1 {
            return Err(WireError::Protocol(
                "invite_delivery_request.schema mismatch".to_owned(),
            ));
        }
        if self.endpoint_auth_bundles.len() != 1 {
            return Err(WireError::Protocol(
                "invite delivery requires a single endpoint_auth_bundles entry".into(),
            ));
        }
        self.invite_commit.validate_shape()?;
        if self.invite_commit.producer_signer_fact_digest.is_none() {
            return Err(WireError::Protocol(
                "invite Commit requires the original signer-fact digest".into(),
            ));
        }
        self.producer_signer_fact.key.validate()?;
        if self.invite_commit.event_ref != self.invite_event.event_id {
            return Err(WireError::Protocol(
                "invite_delivery_request.invite_commit.event_ref MUST equal invite_event.event_id"
                    .to_owned(),
            ));
        }
        if !matches!(
            &self.invite_commit.stream_ref,
            StreamRef::Realm { realm_id } if Some(realm_id) == self.invite_event.scope_ref.as_realm_scope()
        ) {
            return Err(WireError::Protocol(
                "invite_delivery_request.invite_commit MUST be on the invite Event's Realm stream"
                    .to_owned(),
            ));
        }
        validate_authority_locator_hints(&self.authority_locator_hints)?;
        self.invite_address.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum InviteDeliveryOutcomeStatus {
    Accepted,
    Duplicate,
    Deferred,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteDeliveryResponseBody {
    pub status: InviteDeliveryOutcomeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub disclosed_outcome: Option<DisclosedInviteDeliveryOutcome>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub received_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub retry_after_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum DisclosedInviteDeliveryOutcome {
    Delivered,
    Blocked,
}

impl InviteDelivery {
    pub const SCHEMA: &'static str = SchemaId::INVITE_DELIVERY_V1;
    /// Registered `maxItems` bound on `entries`; overflow evicts the oldest.
    pub const MAX_ENTRIES: usize = 200;

    /// Constructor that pins the canonical schema discriminator.
    pub fn new(updated_at: Timestamp, entries: Vec<InviteDeliveryEntry>) -> Self {
        Self {
            schema: SchemaId::INVITE_DELIVERY_V1.to_owned(),
            updated_at,
            delivery_entries: entries,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SchemaId::INVITE_DELIVERY_V1 {
            return Err(WireError::Protocol(
                "invite_delivery.schema mismatch".to_owned(),
            ));
        }
        if self.delivery_entries.len() > Self::MAX_ENTRIES {
            return Err(WireError::Protocol(format!(
                "invite_delivery.delivery_entries exceeds {} entries",
                Self::MAX_ENTRIES
            )));
        }
        for (index, entry) in self.delivery_entries.iter().enumerate() {
            entry.validate()?;
            if self.delivery_entries[..index]
                .iter()
                .any(|prior| prior.invite_id == entry.invite_id)
            {
                return Err(WireError::Protocol(
                    "invite_delivery.delivery_entries must carry at most one entry per invite_id"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

impl InviteDeliveryEntry {
    pub fn validate(&self) -> Result<()> {
        validate_authority_locator_hints(&self.authority_locator_hints)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct InviteReceivePolicy {
    pub schema: String,
    pub account_id: AccountId,
    pub holder_allowed_introduction_kinds: Vec<String>,
    pub explicit_address_behavior: InviteReceiveAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub handle_claim_behavior: Option<InviteReceiveAction>,
    pub unknown_invites: UnknownInviteAction,
    /// Holder-selected consent gate profile (`consent-model.md` §6.1). Omitted
    /// on the wire means `default`; the canonical serialization omits the
    /// default so existing policies keep their bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub consent_profile: Option<arkret_wire::ConsentProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub new_source_quota: Option<arkret_wire::NewSourceQuotaOverride>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub allowed_handle_domains: arkret_canonical::OptionalField<Vec<arkret_wire::CanonicalDomain>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub denied_handle_domains: arkret_canonical::OptionalField<Vec<arkret_wire::CanonicalDomain>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub trusted_handle_issuer_ids: arkret_canonical::OptionalField<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub trusted_directory_ids: arkret_canonical::OptionalField<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub trusted_realm_ids: arkret_canonical::OptionalField<Vec<RealmId>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub trusted_source_ids: arkret_canonical::OptionalField<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub denied_source_ids: arkret_canonical::OptionalField<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub denied_actor_ids: arkret_canonical::OptionalField<Vec<ActorId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub disclosure: Option<DisclosurePolicy>,
}

impl InviteReceivePolicy {
    pub const SCHEMA: &'static str = SchemaId::INVITE_RECEIVE_POLICY_V1;
    /// Build the fail-closed default from `invite-addressing.md` §5.
    ///
    /// The subject is already a validated DID so callers cannot silently
    /// substitute a placeholder principal when identity parsing fails.
    #[must_use]
    pub fn spec_default(account_id: AccountId) -> Self {
        Self {
            schema: SchemaId::INVITE_RECEIVE_POLICY_V1.to_owned(),
            account_id,
            holder_allowed_introduction_kinds: vec![
                "locator_ref".to_owned(),
                "consent_grant".to_owned(),
                "shared_realm".to_owned(),
            ],
            explicit_address_behavior: InviteReceiveAction::Quarantine,
            handle_claim_behavior: Some(InviteReceiveAction::Quarantine),
            unknown_invites: UnknownInviteAction::Drop,
            consent_profile: Some(arkret_wire::ConsentProfile::Default),
            new_source_quota: None,
            allowed_handle_domains: Default::default(),
            denied_handle_domains: Default::default(),
            trusted_handle_issuer_ids: Default::default(),
            trusted_directory_ids: Default::default(),
            trusted_realm_ids: Default::default(),
            trusted_source_ids: Default::default(),
            denied_source_ids: Default::default(),
            denied_actor_ids: Default::default(),
            disclosure: Some(DisclosurePolicy {
                high_trust: Some(DisclosureLevel::Outcome),
                discovery_trust: Some(DisclosureLevel::Opaque),
                low_trust: Some(DisclosureLevel::Opaque),
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum DisclosureLevel {
    Opaque,
    Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DisclosurePolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub high_trust: Option<DisclosureLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub discovery_trust: Option<DisclosureLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub low_trust: Option<DisclosureLevel>,
}

include!("generated/invite_addressing_contracts.rs");
