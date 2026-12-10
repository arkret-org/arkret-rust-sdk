//! Bind the complete winning admission receipt to the participant's signed request.
use arkret_wire::{Hash, MlsWelcomeRecipientEndpoint};

use crate::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};

impl KeyPackagesClaimRequestBody {
    pub fn matches_join_receipt(
        &self,
        receipt: &arkret_wire::MlsJoinAdmissionReceipt,
        digest: &Hash,
    ) -> bool {
        let reservation = &receipt.commitment.reservation;
        let PeerKeyPackageRequesterAuthorization::Device {
            verification_method,
            requester_device_id,
            device_authorize_event_id,
            ..
        } = &self.requester_authorization
        else {
            return false;
        };
        let Some(target) = reservation.target.actor_id.as_account_id() else {
            return false;
        };
        let Some(committer) = reservation.committer.actor_id.as_account_id() else {
            return false;
        };
        let MlsWelcomeRecipientEndpoint::Device { device_id } = &reservation.target.endpoint else {
            return false;
        };
        self.target_membership_commit_id.is_some()
            && self.target_account_id.as_ref() == Some(target)
            && self.requester_account_id.as_ref() == Some(committer)
            && self.service_binding.source_id == committer.station_id
            && self.service_binding.destination_id == target.station_id
            && reservation.issuer_station_id == committer.station_id
            && self.target_device_ids.as_slice() == std::slice::from_ref(device_id)
            && matches!(&reservation.committer.endpoint, MlsWelcomeRecipientEndpoint::Device { device_id } if device_id == requester_device_id)
            && verification_method == &reservation.committer.verification_method
            && device_authorize_event_id == &reservation.committer.authorization_event_ref
            && self.effective_scope == reservation.effective_scope
            && self.mls_group_id == reservation.mls_group_id
            && self.intended_realm_id == reservation.realm_id
            && reservation.post_join_claim_max_count == Some(1)
            && receipt.commitment.claim_attestation.is_none()
            && reservation.issued_at <= receipt.issued_at
            && receipt.issued_at < reservation.expires_at
            && arkret_canonical::canonical_sha256(receipt)
                .is_ok_and(|value| value == digest.as_str())
    }
}

impl KeyPackagesClaimRequestBody {
    pub(crate) fn matches_leaf_allocation(
        &self,
        grant: &arkret_wire::MlsLeafAllocation,
        digest: &Hash,
    ) -> bool {
        let Some(target) = grant.target.actor_id.as_account_id() else {
            return false;
        };
        let MlsWelcomeRecipientEndpoint::Device { device_id } = &grant.target.endpoint else {
            return false;
        };
        let sender = &grant.committer;
        let matches_actor = match &self.requester_authorization {
            PeerKeyPackageRequesterAuthorization::Device { .. } => self
                .requester_account_id
                .as_ref()
                .is_some_and(|account| sender.actor_id.as_account_id() == Some(account)),
            PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => {
                self.requester_actor_id.as_ref() == Some(&sender.actor_id)
            }
            PeerKeyPackageRequesterAuthorization::Agent {
                requester_agent_id, ..
            } => sender.actor_id.as_account_id().is_some_and(|account| {
                &account.principal_id == requester_agent_id
                    && account.station_id == self.service_binding.source_id
            }),
        };
        let matches_endpoint = match &self.requester_authorization {
            PeerKeyPackageRequesterAuthorization::Device {
                requester_device_id,
                device_authorize_event_id,
                verification_method,
                ..
            }
            | PeerKeyPackageRequesterAuthorization::RealmDevice {
                requester_device_id,
                device_authorize_event_id,
                verification_method,
                ..
            } => {
                matches!(&sender.endpoint, MlsWelcomeRecipientEndpoint::Device { device_id } if device_id == requester_device_id)
                    && device_authorize_event_id == &sender.authorization_event_ref
                    && verification_method == &sender.verification_method
            }
            PeerKeyPackageRequesterAuthorization::Agent {
                agent_key_authorize_event_id,
                verification_method,
                ..
            } => {
                matches!(&sender.endpoint, MlsWelcomeRecipientEndpoint::AgentRuntime { verification_method: method } if method == verification_method)
                    && agent_key_authorize_event_id == &sender.authorization_event_ref
                    && verification_method == &sender.verification_method
            }
        };
        matches_actor
            && matches_endpoint
            && grant.validate_shape().is_ok()
            && self.target_account_id.as_ref() == Some(target)
            && self.service_binding.destination_id == target.station_id
            && self.target_device_ids.as_slice() == std::slice::from_ref(device_id)
            && self.target_membership_commit_id.as_ref() == Some(&grant.target_membership_commit_id)
            && self.effective_scope == grant.effective_scope
            && self.mls_group_id == grant.mls_group_id
            && arkret_canonical::canonical_sha256(grant)
                .is_ok_and(|actual| actual == digest.as_str())
    }
}
