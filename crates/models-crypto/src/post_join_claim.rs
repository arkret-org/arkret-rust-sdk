//! Bind the leaf allocation to the participant's signed request.
use arkret_wire::EndpointId;

use crate::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};

impl KeyPackagesClaimRequestBody {
    pub(crate) fn matches_leaf_allocation(&self, grant: &arkret_wire::MlsLeafAllocation) -> bool {
        let Some(target) = grant.target.actor_id.as_account_id() else {
            return false;
        };
        let EndpointId::Device { device_id } = &grant.target.endpoint else {
            return false;
        };
        let authorized = if let arkret_wire::MlsLeafCommitter::Exact(sender) = &grant.committer {
            let matches_actor = match &self.requester_authorization {
                PeerKeyPackageRequesterAuthorization::Device { .. } => self
                    .requester_account_id
                    .as_ref()
                    .is_some_and(|account| sender.actor_id.as_account_id() == Some(account)),
                PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => {
                    self.requester_actor_id.as_ref() == Some(&sender.actor_id)
                }
                PeerKeyPackageRequesterAuthorization::Agent { .. } => {
                    sender.actor_id.as_account_id().is_some_and(|account| {
                        Some(account) == self.requester_account_id.as_ref()
                            && account.station_id == self.service_binding.source_id
                    })
                }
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
                    matches!(&sender.endpoint, EndpointId::Device { device_id } if device_id == requester_device_id)
                        && device_authorize_event_id == &sender.authorization_event_ref
                        && verification_method == &sender.verification_method
                }
                PeerKeyPackageRequesterAuthorization::Agent {
                    agent_key_authorize_event_id,
                    verification_method,
                    ..
                } => {
                    matches!(&sender.endpoint, EndpointId::AgentRuntime { verification_method: method } if method == verification_method)
                        && agent_key_authorize_event_id == &sender.authorization_event_ref
                        && verification_method == &sender.verification_method
                }
            };
            matches_actor && matches_endpoint
        } else {
            grant.replaced_leaf.is_none()
        };
        authorized
            && grant.validate_shape().is_ok()
            && self.target_account_id.as_ref() == Some(target)
            && self.service_binding.destination_id == target.station_id
            && self.target_device_ids.as_slice() == std::slice::from_ref(device_id)
            && self.target_membership_commit_id.as_ref() == Some(&grant.target_membership_commit_id)
            && self.intended_scope == grant.effective_scope
            && grant.effective_scope.canonical_mls_group_id().ok().as_ref()
                == Some(&self.mls_group_id)
    }
}
