//! One portable KeyPackage claim, signed by its issuer during the claim transaction.

use arkret_wire::{
    ActorId, Base64UrlString, DidCoreId, EventId, Hash, KeypackageClaimId, MlsGroupId,
    MlsWelcomeRecipientEndpoint, NonEmptyString, RealmCommitAuthorityRef, RealmCommitId, RealmId,
    Result, ScopeRef, WireError,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::KeyOperationSignature;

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
