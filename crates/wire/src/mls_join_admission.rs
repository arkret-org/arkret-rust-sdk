//! Signed material shared by MLS claim, membership and Event submission carriers.
use arkret_canonical::generated::binding_prefixes::DomainPrefix;
use arkret_canonical::{DigestSuite, canonical_sha256};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    ActorId, Base64UrlString, DidCoreId, DidUrl, Event, EventId, Hash, KeypackageClaimId,
    MlsGroupId, MlsWelcomeRecipientEndpoint, NonEmptyString, RealmCommitAuthorityRef,
    RealmCommitId, RealmId, Result, ScopeRef, WireError,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyOperationSignature {
    pub kid: NonEmptyString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub signature_algorithm: Option<NonEmptyString>,
    pub signature: Base64UrlString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageClaimAttestation {
    pub issuer_station_id: DidCoreId,
    pub source_station_id: DidCoreId,
    #[serde(with = "crate::claim_request_id")]
    pub claim_request_id: Base64UrlString,
    pub request_digest: Hash,
    pub claim_id: KeypackageClaimId,
    pub intended_realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_membership_commit_id: Option<RealmCommitId>,
    pub requester_actor_id: ActorId,
    pub actor_id: ActorId,
    pub endpoint: MlsWelcomeRecipientEndpoint,
    pub authorization_event_ref: EventId,
    pub keypackage_ref: NonEmptyString,
    pub leaf_signature_key_base64url: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_authority_ref: Option<RealmCommitAuthorityRef>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub claimed_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub leaf_allocation_digest: Option<Hash>,
    pub signature: KeyOperationSignature,
}

impl KeyPackageClaimAttestation {
    pub fn validate_shape(&self) -> Result<()> {
        let invalid = || WireError::Protocol("inconsistent KeyPackage claim attestation".into());
        if (self.leaf_allocation_digest.is_some() && self.target_membership_commit_id.is_none())
            || self.claimed_at >= self.expires_at
            || !(22..=128).contains(&self.claim_request_id.as_str().len())
            || self.effective_scope.realm_id_opt() != Some(&self.intended_realm_id)
            || self.effective_scope.canonical_mls_group_id()? != self.mls_group_id
            || matches!(self.requester_actor_id, ActorId::Service { .. })
        {
            return Err(invalid());
        }
        match (&self.actor_id, &self.claim_authority_ref) {
            (ActorId::Account { account_id }, None)
                if account_id.station_id == self.issuer_station_id => {}
            (ActorId::Realm { .. }, Some(_))
                if matches!(self.endpoint, MlsWelcomeRecipientEndpoint::Device { .. }) => {}
            _ => return Err(invalid()),
        }
        if self
            .requester_actor_id
            .as_account_id()
            .is_some_and(|account| account.station_id != self.source_station_id)
        {
            return Err(invalid());
        }
        let key = arkret_canonical::base64url_decode(self.leaf_signature_key_base64url.as_str())?;
        if key.len() != 32
            || arkret_canonical::base64url_encode(key) != self.leaf_signature_key_base64url.as_str()
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let mut body = serde_json::to_value(self)?;
        body.as_object_mut()
            .expect("claim attestation serializes as an object")
            .remove("signature");
        let mut bytes = DomainPrefix::AK_KEYPACKAGE_CLAIM_ATTESTATION_V1.to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&body)?);
        Ok(bytes)
    }
}

/// The endpoint recovers by the reference it originally published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageDisposalRequestBody {
    pub keypackage_ref: NonEmptyString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageDisposalProof {
    pub issuer_station_id: DidCoreId,
    pub owner: MlsJoinSigner,
    pub keypackage_ref: NonEmptyString,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    pub signature: KeyOperationSignature,
}

impl KeyPackageDisposalProof {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_KEYPACKAGE_DISPOSAL_V1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum KeyPackageDisposalResponseBody {
    Proof { proof: Box<KeyPackageDisposalProof> },
    Pending { pending: ClaimFinalityPending },
}

/// A GC query carries the immutable proof originally issued by the recipient Station.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsClaimFinalityRequestBody {
    pub claim_attestation: KeyPackageClaimAttestation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsClaimFinalityProof {
    pub governance_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub claim_attestation: KeyPackageClaimAttestation,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub checked_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub commit_event_ref: Option<EventId>,
    pub signature: KeyOperationSignature,
}

impl MlsClaimFinalityProof {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_CLAIM_FINALITY_V1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum MlsClaimFinalityResponseBody {
    Proof { proof: Box<MlsClaimFinalityProof> },
    Pending { pending: ClaimFinalityPending },
}

/// The pending alternative has exactly one legal JSON value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "bool", into = "bool")]
pub struct ClaimFinalityPending;

impl TryFrom<bool> for ClaimFinalityPending {
    type Error = &'static str;
    fn try_from(value: bool) -> std::result::Result<Self, Self::Error> {
        value.then_some(Self).ok_or("pending must be true")
    }
}

impl From<ClaimFinalityPending> for bool {
    fn from(_: ClaimFinalityPending) -> Self {
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsJoinSigner {
    pub actor_id: ActorId,
    pub endpoint: MlsWelcomeRecipientEndpoint,
    pub authorization_event_ref: EventId,
    pub verification_method: DidUrl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsReplacedLeaf {
    pub commit_event_ref: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub consumed_proposal_ordinal: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsLeafAllocation {
    pub nonce: Base64UrlString,
    pub genesis_event_ref: EventId,
    pub target_membership_commit_id: RealmCommitId,
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    pub target: MlsJoinSigner,
    pub committer: MlsJoinSigner,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub replaced_leaf: Option<MlsReplacedLeaf>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub maintenance_authority_event_ref: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub signature: Option<KeyOperationSignature>,
}

impl MlsLeafAllocation {
    pub fn validate_shape(&self) -> Result<()> {
        let authority = match (&self.signature, &self.maintenance_authority_event_ref) {
            (Some(signature), None) => {
                signature.kid.as_str() == self.target.verification_method.as_str()
            }
            (None, Some(_)) => self.replaced_leaf.is_some(),
            _ => false,
        };
        if !authority
            || self.issued_at >= self.expires_at
            || arkret_canonical::base64url_decode(self.nonce.as_str())?.len() != 32
            || !matches!(self.effective_scope, ScopeRef::Realm { .. })
            || self.effective_scope.canonical_mls_group_id()? != self.mls_group_id
            || self.target.actor_id.as_account_id().is_none()
            || !matches!(
                self.target.endpoint,
                MlsWelcomeRecipientEndpoint::Device { .. }
            )
        {
            return Err(WireError::Protocol(
                "invalid leaf allocation authorization".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_LEAF_ALLOCATION_V1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsJoinReservation {
    #[serde(deserialize_with = "crate::deserialize_bounded_non_typed_identifier")]
    pub admission_id: String,
    pub join_event_ref: EventId,
    pub join_event_envelope_digest: Hash,
    pub realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub base_group_state_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub previous_epoch: u64,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub key_access_revision: u64,
    pub cipher_suite: NonEmptyString,
    pub target: MlsJoinSigner,
    pub committer: MlsJoinSigner,
    pub successor: MlsJoinSigner,
    pub issuer_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub signature: KeyOperationSignature,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_claim_limit"
    )]
    pub post_join_claim_limit: Option<u8>,
}

fn deserialize_claim_limit<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u8>, D::Error> {
    match u8::deserialize(d)? {
        1 => Ok(Some(1)),
        _ => Err(serde::de::Error::custom(
            "post_join_claim_limit must be one",
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum MlsJoinReceiptIssueRequestBody {
    Reserve {
        event: Event,
        reservation: Box<MlsJoinReservation>,
        #[serde(with = "crate::claim_request_id")]
        claim_request_id: Base64UrlString,
    },
    Issue {
        event: Event,
        commitment: Box<MlsJoinCommitment>,
    },
}

impl MlsJoinReceiptIssueRequestBody {
    pub fn originals(&self) -> (&Event, &MlsJoinReservation) {
        match self {
            Self::Reserve {
                event, reservation, ..
            } => (event, reservation),
            Self::Issue { event, commitment } => (event, &commitment.reservation),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum MlsJoinReceiptIssueResponseBody {
    Reserved {
        reservation: Box<MlsJoinReservation>,
    },
    Issued {
        admission_receipt: Box<MlsJoinAdmissionReceipt>,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsJoinDeviceCheck {
    pub issuer_station_id: DidCoreId,
    pub request_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub checked_at: DateTime<Utc>,
    pub public_key_base64url: Base64UrlString,
    pub signature: KeyOperationSignature,
}

impl MlsJoinDeviceCheck {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_DEVICE_CHECK_V1)
    }
}

impl MlsJoinReservation {
    /// Bind the original producer proof as well as the content-addressed membership proposal.
    pub fn verify_member_event(&self, event: &Event) -> Result<()> {
        if self.post_join_claim_limit.is_some()
            && !Uuid::parse_str(&self.admission_id)
                .is_ok_and(|id| id.to_string() == self.admission_id)
        {
            return Err(WireError::Protocol(
                "ordinary single-use reservation needs its canonical compensation UUID".into(),
            ));
        }
        event.verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)?;
        let target = &self.target.actor_id;
        let membership = match event.kind.as_str() {
            "ak.member.state" => {
                event
                    .payload
                    .get("membership")
                    .and_then(|value| value.as_str())
                    == Some("join")
                    && event.payload.get("member_id") == Some(&serde_json::to_value(target)?)
            }
            "ak.invite.accept" | "ak.realm_invite_link.accept" => {
                let subject = if event.kind.as_str() == "ak.invite.accept" {
                    "invitee_account_id"
                } else {
                    "subject_account_id"
                };
                &event.actor_id == target
                    && target.as_account_id().is_some_and(|account| {
                        serde_json::to_value(account)
                            .is_ok_and(|expected| event.payload.get(subject) == Some(&expected))
                    })
            }
            _ => false,
        };
        if !membership
            || event.producer_proof.is_none()
            || event.event_id != self.join_event_ref
            || event.realm_id != self.realm_id
            || event.scope_ref != self.effective_scope
            || canonical_sha256(event)? != self.join_event_envelope_digest.as_str()
        {
            return Err(WireError::Protocol(
                "member Event differs from its signed reservation".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_RESERVATION_V1)
    }
}

fn signing_bytes(object: &impl Serialize, prefix: &[u8]) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(object)?;
    value
        .as_object_mut()
        .expect("signed MLS object")
        .remove("signature");
    let mut bytes = prefix.to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsJoinCommitment {
    pub reservation: MlsJoinReservation,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_attestation: Option<KeyPackageClaimAttestation>,
    pub signature: KeyOperationSignature,
}

impl MlsJoinCommitment {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_COMMITMENT_V1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsJoinAdmissionReceipt {
    pub commitment: MlsJoinCommitment,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: DateTime<Utc>,
    pub signature: KeyOperationSignature,
}

impl MlsJoinAdmissionReceipt {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_ADMISSION_RECEIPT_V1)
    }
}

use uuid::Uuid;

use crate::{MembershipCompensationAction, MembershipCompensationDelegationRef};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationSignature {
    pub verification_method: DidUrl,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    pub jws: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationDelegationCore {
    pub admission_id: Uuid,
    pub join_event_ref: EventId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reservation_digest: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub join_commit_ref: Option<RealmCommitId>,
    pub subject_id: ActorId,
    pub executor_id: ActorId,
    pub executor_service_id: DidCoreId,
    pub verification_method: DidUrl,
    pub resource_realm_id: RealmId,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub action: MembershipCompensationAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipCompensationDelegation {
    pub delegation_id: MembershipCompensationDelegationRef,
    pub core: MembershipCompensationDelegationCore,
    pub proof: OperationSignature,
}

impl MembershipCompensationDelegation {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let proof = serde_json::to_value(&self.proof)?;
        Ok(arkret_canonical::canonical_json_bytes(
            &serde_json::json!({
                "core":self.core, "delegation_id":self.delegation_id,
                "verification_method":self.proof.verification_method, "created_at":proof["created_at"]
            }),
        )?)
    }
    pub fn validate_content_address(&self) -> Result<()> {
        if self.core.join_commit_ref.is_some() == self.core.reservation_digest.is_some() {
            return Err(WireError::Protocol(
                "delegation must bind either the signed reservation or the accepted join".into(),
            ));
        }
        let bytes = crate::canonical::canonical_json_bytes(&self.core)?;
        let digest = crate::canonical::sha256_digest(bytes);
        let suffix = digest.strip_prefix("sha256:").unwrap_or_default();
        if self.delegation_id.as_str()
            != format!("ak:membership_compensation_delegation:sha256:{suffix}")
        {
            return Err(WireError::Protocol(
                "membership compensation delegation_id does not address core".to_owned(),
            ));
        }
        Ok(())
    }
}
