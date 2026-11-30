//! Ordinary first admission. A grant binds one complete, endpoint-signed claim.
use crate::{MlsJoinReservation, KeyOperationSignature, KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};
use arkret_canonical::{canonical_sha256, generated::binding_prefixes::DomainPrefix};
use arkret_wire::{Base64UrlString, DidCoreId, Event, Hash, MlsWelcomeRecipientEndpoint, RealmJoinCandidate, RequestId, Result, ScopeRef, WireError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsFirstJoinClaimConsent {
    pub reservation_digest: Hash,
    pub claim_request_id: Base64UrlString,
    pub claim_fields_digest: Hash,
    pub signature: KeyOperationSignature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsFirstJoinClaimGrant {
    pub request_id: RequestId,
    pub request_digest: Hash,
    pub issuer_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub checked_at: DateTime<Utc>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
    pub signature: KeyOperationSignature,
}

fn signing_bytes(object: &impl Serialize, prefix: &[u8]) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(object)?;
    value.as_object_mut().expect("signed MLS object").remove("signature");
    let mut bytes = prefix.to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
    Ok(bytes)
}

impl MlsFirstJoinClaimConsent {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_FIRST_JOIN_CLAIM_CONSENT_V1)
    }
}

impl MlsFirstJoinClaimGrant {
    /// Governor-local cutoff for a new authorization. Already expired inputs cannot produce a grant.
    pub fn issuance_deadline(
        checked_at: DateTime<Utc>,
        claim: &KeyPackagesClaimRequestBody,
        governance_expires_at: Option<DateTime<Utc>>,
    ) -> Result<DateTime<Utc>> {
        let reservation = &claim.first_join_evidence.as_ref().ok_or_else(|| {
            WireError::Protocol("first admission requires its original reservation".into())
        })?.reservation;
        let limit = checked_at.checked_add_signed(chrono::Duration::seconds(30))
            .ok_or_else(|| WireError::Protocol("invalid grant time".into()))?
            .min(reservation.expires_at).min(claim.expires_at);
        let expires_at = governance_expires_at.map_or(limit, |at| at.min(limit));
        if expires_at <= checked_at || checked_at < reservation.issued_at {
            return Err(WireError::Protocol("first admission authorization is outside its issuance window".into()));
        }
        Ok(expires_at)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(self, DomainPrefix::AK_MLS_FIRST_JOIN_CLAIM_GRANT_V1)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsFirstJoinClaimEvidence {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub event: Event,
    pub reservation: MlsJoinReservation,
    pub consent: MlsFirstJoinClaimConsent,
    pub authority_locator_hints: Vec<RealmJoinCandidate>,
}

impl MlsFirstJoinClaimEvidence {
    pub fn validate_binding(&self, claim: &KeyPackagesClaimRequestBody) -> Result<()> {
        let invalid = || WireError::Protocol("first-join evidence differs from the signed allocation intent".into());
        let r = &self.reservation;
        let target = r.target.actor_id.as_account_id().ok_or_else(invalid)?;
        let committer = r.committer.actor_id.as_account_id().ok_or_else(invalid)?;
        let MlsWelcomeRecipientEndpoint::Device {device_id} = &r.target.endpoint else { return Err(invalid()) };
        let PeerKeyPackageRequesterAuthorization::Device { verification_method, requester_device_id, device_authorize_event_id,..} = &claim.requester_authorization else {return Err(invalid())};
        let consent = &self.consent;
        if !matches!(&r.committer.endpoint, MlsWelcomeRecipientEndpoint::Device{device_id} if device_id == requester_device_id)
            || verification_method != &r.committer.verification_method || device_authorize_event_id != &r.committer.authorization_event_ref
            || claim.target_device_ids.as_slice() != std::slice::from_ref(device_id)
            || claim.target_account_id.as_ref()!=Some(target) || claim.requester_account_id.as_ref()!=Some(committer)
            || claim.service_binding.destination_id!=target.station_id || claim.service_binding.source_id!=committer.station_id
            || r.issuer_station_id!=committer.station_id
            || !matches!(r.effective_scope,ScopeRef::Realm{..}) || r.effective_scope!=claim.effective_scope
            || r.realm_id!=claim.intended_realm_id || r.mls_group_id!=claim.mls_group_id
            || r.issued_at>=r.expires_at || r.signature.kid.as_str()!=r.target.verification_method.as_str()
            || consent.signature.kid!=r.signature.kid || consent.claim_request_id!=claim.claim_request_id
            || consent.reservation_digest.as_str()!=canonical_sha256(r)?
            || consent.claim_fields_digest.as_str()!=claim.first_join_fields_digest()?
            || claim.first_join_evidence_digest.as_ref().map(Hash::as_str)!=Some(canonical_sha256(self)?.as_str()) {
            return Err(invalid())
        }
        arkret_wire::validate_authority_locator_hints(&self.authority_locator_hints)?;
        r.verify_member_event(&self.event)
    }
}

impl KeyPackagesClaimRequestBody {
    pub fn first_join_fields_digest(&self) -> Result<String> {
        let mut request = self.unsigned_request();
        request.first_join_evidence_digest = None;
        canonical_sha256(&serde_json::json!({"request": request, "service_binding": self.service_binding})).map_err(Into::into)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsFirstJoinClaimRequestBody {
    pub request_id: RequestId,
    pub claim: KeyPackagesClaimRequestBody,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsFirstJoinClaimResponseBody {
    pub grant: MlsFirstJoinClaimGrant,
}
