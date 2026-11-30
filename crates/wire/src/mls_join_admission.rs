//! Signed material shared by MLS claim, membership and Event submission carriers.
use crate::{
    ActorId, Base64UrlString, DidCoreId, DidUrl, Event, EventId, Hash, KeypackageClaimId, MlsGroupId,
    MlsWelcomeRecipientEndpoint, NonEmptyString, RealmCommitAuthorityRef, RealmCommitId, RealmId, Result,
    ScopeRef, WireError,
};
use arkret_canonical::{canonical_sha256, DigestSuite, generated::binding_prefixes::DomainPrefix};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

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
    pub signature: KeyOperationSignature,
}

impl KeyPackageClaimAttestation {
    pub fn validate_shape(&self) -> Result<()> {
        let invalid = || WireError::Protocol("inconsistent KeyPackage claim attestation".into());
        if self.claimed_at >= self.expires_at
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
        let mut bytes = arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEYPACKAGE_CLAIM_ATTESTATION_V1.to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&body)?);
        Ok(bytes)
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
}

impl MlsJoinReservation {
    /// Bind the original producer proof as well as the content-addressed membership proposal.
    pub fn verify_member_event(&self, event: &Event) -> Result<()> {
        event.verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)?;
        let target = &self.target.actor_id;
        let membership = match event.kind.as_str() {
            "ak.member.state" => {
                event.payload.get("membership").and_then(|value| value.as_str()) == Some("join")
                    && event.payload.get("member_id") == Some(&serde_json::to_value(target)?)
            }
            "ak.invite.accept" | "ak.realm_invite_link.accept" => {
                let subject = if event.kind.as_str() == "ak.invite.accept" {
                    "invitee_account_id"
                } else {
                    "subject_account_id"
                };
                &event.actor_id == target && target.as_account_id().is_some_and(|account|
                    serde_json::to_value(account).is_ok_and(|expected| event.payload.get(subject) == Some(&expected)))
            }
            _ => false,
        };
        if !membership || event.producer_proof.is_none() || event.event_id != self.join_event_ref
            || event.realm_id != self.realm_id || event.scope_ref != self.effective_scope
            || canonical_sha256(event)? != self.join_event_envelope_digest.as_str() {
            return Err(WireError::Protocol("member Event differs from its signed reservation".into()));
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_JOIN_RESERVATION_V1)
    }
}

fn signing_bytes(object: &impl Serialize, prefix: &[u8]) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(object)?;
    value.as_object_mut().expect("signed MLS object").remove("signature");
    let mut bytes = prefix.to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
    Ok(bytes)
}


#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsJoinCommitment {
    pub reservation: MlsJoinReservation,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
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
