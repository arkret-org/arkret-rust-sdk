//! Signed material shared by MLS claim, membership and Event submission carriers.
use arkret_canonical::generated::binding_prefixes::DomainPrefix;
use arkret_canonical::{DigestSuite, Timestamp, canonical_sha256};
use serde::{Deserialize, Serialize};

use crate::{
    ActorId, Base64UrlString, DidCoreId, DidUrl, EndpointId, Event, EventId, Hash,
    KeypackageClaimId, MlsGroupId, NonEmptyString, RealmId, Result, ScopeRef,
    StreamCommitAuthorityRef, StreamCommitId, WireError,
};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyOperationSignature {
    #[serde(
        rename = "verification_method",
        deserialize_with = "deserialize_key_method"
    )]
    pub kid: NonEmptyString,
    /// Local algorithm metadata. The v1 carrier fixes Ed25519 and forbids
    /// a peer-supplied algorithm selection.
    #[serde(skip)]
    pub signature_algorithm: Option<NonEmptyString>,
    pub signature: Base64UrlString,
}

fn deserialize_key_method<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<NonEmptyString, D::Error> {
    let value = DidUrl::deserialize(d)?;
    NonEmptyString::new(value.as_str().to_owned()).map_err(serde::de::Error::custom)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageClaimAttestation {
    pub issuer_station_id: DidCoreId,
    pub source_station_id: DidCoreId,
    #[serde(with = "crate::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    pub request_digest: Hash,
    pub claim_id: KeypackageClaimId,
    pub intended_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_membership_commit_id: Option<StreamCommitId>,
    pub requester_actor_id: ActorId,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
    pub keypackage_ref: NonEmptyString,
    pub leaf_signature_key_base64url: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_authority_ref: Option<StreamCommitAuthorityRef>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub claimed_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub leaf_allocation_digest: Option<Hash>,
    #[serde(
        rename = "endpoint_bundle_id",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub endpoint_bundle_id: Option<crate::EndpointAuthBundleId>,
    pub signature: KeyOperationSignature,
}

impl KeyPackageClaimAttestation {
    pub fn is_live_at(&self, now: Timestamp) -> bool {
        arkret_identifiers::ProtocolTimeToleranceScenario::MlsClaim.accepts_window(
            self.claimed_at,
            self.expires_at,
            now,
        )
    }

    pub fn covers_commit(&self, committed_at: Timestamp) -> bool {
        arkret_identifiers::ProtocolTimeToleranceScenario::MlsClaimCommit.accepts_window(
            self.claimed_at,
            self.expires_at,
            committed_at,
        )
    }

    pub fn validate_shape(&self) -> Result<()> {
        let invalid = || WireError::Protocol("inconsistent KeyPackage claim attestation".into());
        if (self.leaf_allocation_digest.is_some() && self.target_membership_commit_id.is_none())
            || !arkret_identifiers::ProtocolTimeToleranceScenario::MlsClaim
                .accepts_lifetime(self.claimed_at, self.expires_at)
            || !(22..=128).contains(&self.claim_request_token.as_str().len())
            || self.intended_scope.canonical_mls_group_id()? != self.mls_group_id
            || matches!(self.requester_actor_id, ActorId::Service { .. })
        {
            return Err(invalid());
        }
        match (&self.actor_id, &self.claim_authority_ref) {
            (ActorId::Account { account_id }, None)
                if account_id.station_id == self.issuer_station_id => {}
            (ActorId::Realm { .. }, Some(_))
                if matches!(self.endpoint, EndpointId::Device { .. }) => {}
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
#[serde(untagged, deny_unknown_fields)]
pub enum KeyPackageDisposalResponseBody {
    Disposable {
        #[serde(
            deserialize_with = "deserialize_disposable",
            serialize_with = "serialize_disposable"
        )]
        disposable: bool,
        keypackage_ref: Hash,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        closed_at: Timestamp,
    },
    Pending {
        pending: ClaimFinalityPending,
    },
}

fn deserialize_disposable<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<bool, D::Error> {
    let value = bool::deserialize(deserializer)?;
    if !value {
        return Err(serde::de::Error::custom("disposable must be true"));
    }
    Ok(value)
}

fn serialize_disposable<S: serde::Serializer>(
    value: &bool,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if !value {
        return Err(serde::ser::Error::custom("disposable must be true"));
    }
    serializer.serialize_bool(true)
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
    pub checked_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "commit_event_id")]
    pub commit_event_ref: Option<EventId>,
    pub signature: KeyOperationSignature,
}

impl MlsClaimFinalityProof {
    pub fn is_timely_at(&self, now: Timestamp) -> bool {
        arkret_identifiers::ProtocolTimeToleranceScenario::MlsFinality
            .accepts_at(self.checked_at, now)
            && (self.commit_event_ref.is_some()
                || self.checked_at >= self.claim_attestation.expires_at)
    }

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
    pub endpoint: EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
    pub verification_method: DidUrl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsReplacedLeaf {
    #[serde(rename = "commit_event_id")]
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
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    pub target_membership_commit_id: StreamCommitId,
    pub effective_scope: ScopeRef,
    pub target: MlsJoinSigner,
    pub committer: MlsJoinSigner,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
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
    #[serde(rename = "maintenance_authority_event_id")]
    pub maintenance_authority_event_ref: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub signature: Option<KeyOperationSignature>,
}

impl MlsLeafAllocation {
    pub fn is_live_at(&self, now: Timestamp) -> bool {
        arkret_identifiers::ProtocolTimeToleranceScenario::MlsLeaf.accepts_window(
            self.issued_at,
            self.expires_at,
            now,
        )
    }

    pub fn validate_shape(&self) -> Result<()> {
        let authority = match (&self.signature, &self.maintenance_authority_event_ref) {
            (Some(signature), None) => {
                signature.kid.as_str() == self.target.verification_method.as_str()
            }
            (None, Some(_)) => self.replaced_leaf.is_some(),
            _ => false,
        };
        if !authority
            || !arkret_identifiers::ProtocolTimeToleranceScenario::MlsLeaf
                .accepts_lifetime(self.issued_at, self.expires_at)
            || arkret_canonical::base64url_decode(self.nonce.as_str())?.len() != 32
            || !matches!(self.effective_scope, ScopeRef::Realm { .. })
            || self.effective_scope.canonical_mls_group_id().is_err()
            || self.target.actor_id.as_account_id().is_none()
            || !matches!(self.target.endpoint, EndpointId::Device { .. })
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
    #[serde(rename = "join_event_id")]
    pub join_event_ref: EventId,
    pub join_event_envelope_digest: Hash,
    pub realm_id: RealmId,
    pub effective_scope: ScopeRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(rename = "base_group_state_event_id")]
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
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_claim_max_count"
    )]
    pub post_join_claim_max_count: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub timeout_authorization: Option<MlsTimeoutAuthorization>,
    pub signature: KeyOperationSignature,
}

fn deserialize_claim_max_count<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u8>, D::Error> {
    match u8::deserialize(d)? {
        1 => Ok(Some(1)),
        _ => Err(serde::de::Error::custom(
            "post_join_claim_max_count must be one",
        )),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsJoinReceiptIssueRequestBody {
    pub event: Event,
    pub reservation: Box<MlsJoinReservation>,
    pub commitment: Box<MlsJoinCommitment>,
    #[serde(with = "crate::claim_request_token")]
    pub claim_request_token: Base64UrlString,
}

impl MlsJoinReceiptIssueRequestBody {
    pub fn originals(&self) -> (&Event, &MlsJoinReservation) {
        (&self.event, &self.reservation)
    }

    pub fn validate(&self) -> Result<()> {
        self.reservation.verify_member_event(&self.event)?;
        self.commitment.validate_for(&self.reservation)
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
    pub checked_at: Timestamp,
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
        if self.timeout_authorization.is_some()
            && (event.actor_id != self.target.actor_id
                || self.target.actor_id.as_account_id().is_none()
                || self.signature.kid.as_str() != self.target.verification_method.as_str())
        {
            return Err(WireError::Protocol(
                "timeout authorization requires the original account and method".into(),
            ));
        }
        if self.timeout_authorization.is_some() != self.post_join_claim_max_count.is_some() {
            return Err(WireError::Protocol(
                "timeout authorization must match single-use admission".into(),
            ));
        }
        if self.post_join_claim_max_count.is_some_and(|count| {
            count != 1
                || !Uuid::parse_str(&self.admission_id)
                    .is_ok_and(|id| id.to_string() == self.admission_id)
        }) {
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
                    && event.payload.get("member_actor_id") == Some(&serde_json::to_value(target)?)
            }
            // governance-objects §5.3: a directed acceptance names its
            // account only in the envelope. Admission checks the stored target.
            "ak.invite.accept" => {
                &event.actor_id == target
                    && target.as_account_id().is_some()
                    && event.payload.get("invitee_account_id").is_none()
            }
            "ak.realm_invite_link.accept" => {
                // The link proof binds the signed envelope's complete account.
                // Only the accepted use record carries a separate subject.
                &event.actor_id == target
                    && target.as_account_id().is_some()
                    && !event.payload.contains_key("subject_account_id")
                    && event.payload.contains_key("realm_invite_link_id")
                    && event.payload.contains_key("request_id")
                    && event.payload.get("link_proof").is_some_and(|proof| {
                        proof.is_object() && proof.get("transcript_digest").is_none()
                    })
            }
            _ => false,
        };
        if !membership
            || event.producer_proof.is_none()
            || event.event_id != self.join_event_ref
            || event.realm_id().as_ref() != Some(&self.realm_id)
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
    pub reservation_digest: Hash,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_attestation: Option<KeyPackageClaimAttestation>,
    pub signature: KeyOperationSignature,
}

impl MlsJoinCommitment {
    pub fn validate_for(&self, r: &MlsJoinReservation) -> Result<()> {
        if self.reservation_digest.as_str() != canonical_sha256(r)?
            || (r.post_join_claim_max_count.is_some() && self.claim_attestation.is_some())
        {
            return Err(WireError::Protocol(
                "join commitment conflicts with reservation".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_COMMITMENT_V1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsJoinSignedReceipt {
    pub commitment_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub signature: KeyOperationSignature,
}

impl MlsJoinSignedReceipt {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_ADMISSION_RECEIPT_V1)
    }
}

/// A complete ordered set of signed join originals. Signature verification
/// follows these structural and digest checks, using each signer's authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields, try_from = "MlsJoinEvidenceWire")]
pub struct MlsJoinAdmissionReceipt {
    pub reservation: MlsJoinReservation,
    pub commitment: MlsJoinCommitment,
    pub receipt: MlsJoinSignedReceipt,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MlsJoinEvidenceWire {
    reservation: MlsJoinReservation,
    commitment: MlsJoinCommitment,
    receipt: MlsJoinSignedReceipt,
}

impl TryFrom<MlsJoinEvidenceWire> for MlsJoinAdmissionReceipt {
    type Error = WireError;
    fn try_from(wire: MlsJoinEvidenceWire) -> Result<Self> {
        let evidence = Self {
            reservation: wire.reservation,
            commitment: wire.commitment,
            receipt: wire.receipt,
        };
        evidence.validate_linkage()?;
        Ok(evidence)
    }
}

impl MlsJoinAdmissionReceipt {
    /// Only pre-deadline admission calls this. Historical inspection and
    /// post-deadline finality use the signed linkage, not the current clock.
    pub fn validate_live_at(&self, now: Timestamp) -> Result<()> {
        self.validate_linkage()?;
        if !arkret_identifiers::ProtocolTimeToleranceScenario::MlsReservation.accepts_window(
            self.reservation.issued_at,
            self.reservation.expires_at,
            now,
        ) || !arkret_identifiers::ProtocolTimeToleranceScenario::MlsJoinReceipt
            .accepts_at(self.receipt.issued_at, now)
            || self
                .commitment
                .claim_attestation
                .as_ref()
                .is_some_and(|c| !c.is_live_at(now))
        {
            return Err(WireError::Protocol(
                "join evidence outside its online window".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_linkage(&self) -> Result<()> {
        self.commitment.validate_for(&self.reservation)?;
        if self.receipt.commitment_digest.as_str() != canonical_sha256(&self.commitment)? {
            return Err(WireError::Protocol(
                "join receipt conflicts with commitment or reservation window".into(),
            ));
        }
        Ok(())
    }
}

use uuid::Uuid;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlsTimeoutAuthorization {
    LeaveIfNoAdmittedAddAndNoActiveLeaf,
}

/// Governor-private execution evidence. Authority comes from the signed reservation.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsJoinTimeoutCompensation {
    pub join_commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    pub group_state_event_id: EventId,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub checked_at: Timestamp,
    pub admitted_add_count: u8,
    pub active_leaf_count: u8,
}

impl MlsJoinTimeoutCompensation {
    pub fn validate_shape(&self) -> Result<()> {
        if self.admitted_add_count != 0 || self.active_leaf_count != 0 {
            return Err(WireError::Protocol(
                "timeout requires zero admitted Adds and zero active leaves".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlsJoinClaimTerminalOutcome {
    AdmittedAdd,
    CompensatedTimeoutRemove,
    Superseded,
}

/// G-signed verifiable join-claim terminal outcome (`ak.mls_join_claim_terminal_receipt.v1`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsJoinClaimTerminalReceipt {
    pub realm_id: RealmId,
    pub join_commit_id: StreamCommitId,
    pub keypackage_ref: Hash,
    pub claim_id: KeypackageClaimId,
    pub terminal_outcome: MlsJoinClaimTerminalOutcome,
    pub winning_terminal_commit_id: StreamCommitId,
    pub governor_service_id: DidCoreId,
    pub verification_method: DidUrl,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: Base64UrlString,
}

impl MlsJoinClaimTerminalReceipt {
    pub fn is_timely_at(&self, now: Timestamp) -> bool {
        arkret_identifiers::ProtocolTimeToleranceScenario::MlsTerminal
            .accepts_at(self.created_at, now)
    }

    pub fn validate_shape(&self) -> Result<()> {
        let controller = self
            .verification_method
            .as_str()
            .rsplit_once('#')
            .and_then(|(did, fragment)| (!fragment.is_empty()).then_some(did))
            .and_then(|did| crate::Did::new(did.to_owned()).ok())
            .and_then(|did| crate::project_did_to_core_id(&did).ok());
        if controller.as_ref() != Some(&self.governor_service_id)
            || !self.keypackage_ref.as_str().starts_with("sha256:")
            || !arkret_canonical::serde_helpers::signature_64::valid(self.signature.as_str())
        {
            return Err(WireError::Protocol(
                "invalid MlsJoinClaimTerminalReceipt shape or governor method binding".into(),
            ));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_CLAIM_TERMINAL_RECEIPT_V1)
    }
}

/// The reservation issuer queries its own accepted membership and attested claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsJoinFinalityRequestBody {
    pub join_commit_id: StreamCommitId,
    #[serde(deserialize_with = "crate::deserialize_bounded_non_typed_identifier")]
    pub admission_id: String,
    pub claim_attestation: KeyPackageClaimAttestation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum MlsJoinFinalityResponseBody {
    Terminal {
        terminal_receipt: Box<MlsJoinClaimTerminalReceipt>,
    },
    Pending {
        pending: ClaimFinalityPending,
    },
}

impl MlsJoinFinalityRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.claim_attestation.validate_shape()?;
        if self.claim_attestation.target_membership_commit_id.as_ref() != Some(&self.join_commit_id)
            || !Uuid::parse_str(&self.admission_id)
                .is_ok_and(|id| id.to_string() == self.admission_id)
        {
            return Err(WireError::Protocol(
                "join finality requires the original reservation and membership".into(),
            ));
        }
        Ok(())
    }
}

impl MlsJoinFinalityResponseBody {
    /// Structural binding only. The caller authenticates the governor before disposal.
    pub fn validate_for_request(&self, request: &MlsJoinFinalityRequestBody) -> Result<()> {
        request.validate()?;
        if let Self::Terminal {
            terminal_receipt: receipt,
        } = self
        {
            receipt.validate_shape()?;
            let claim = &request.claim_attestation;
            if receipt.join_commit_id != request.join_commit_id
                || receipt.claim_id != claim.claim_id
                || receipt.keypackage_ref.as_str() != claim.keypackage_ref.as_str()
                || Some(&receipt.realm_id) != claim.intended_scope.as_realm_scope()
            {
                return Err(WireError::Protocol(
                    "terminal receipt does not cover the requested claim".into(),
                ));
            }
        }
        Ok(())
    }
}
