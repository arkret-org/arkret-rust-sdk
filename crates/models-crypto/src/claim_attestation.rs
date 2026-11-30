use arkret_wire::{KeyPackageClaimAttestation, MlsWelcomeRecipientEndpoint, Result, WireError};

pub fn validate_record(
    attestation: &KeyPackageClaimAttestation,
    record: &crate::KeyPackageClaimRecord,
    receipt: &crate::PeerKeyPackageClaimReceipt,
) -> Result<()> {
    attestation.validate_shape()?;
    let request = &receipt.request;
    let endpoint_matches = match &attestation.endpoint {
        MlsWelcomeRecipientEndpoint::Device { device_id } => {
            record.device_id.as_ref() == Some(device_id)
                && record.device_authorize_event_id.as_ref()
                    == Some(&attestation.authorization_event_ref)
        }
        MlsWelcomeRecipientEndpoint::AgentRuntime {
            verification_method,
        } => {
            record.agent_verification_method.as_ref() == Some(verification_method)
                && record.agent_key_authorize_event_id.as_ref()
                    == Some(&attestation.authorization_event_ref)
        }
    };
    if !endpoint_matches
        || attestation.claim_id.as_str() != record.claim_id
        || attestation.keypackage_ref.as_str() != record.keypackage_ref
        || attestation.actor_id != record.actor_id
        || attestation.claim_request_id != receipt.claim_request_id
        || attestation.request_digest != receipt.request_digest
        || attestation.issuer_station_id != receipt.destination_id
        || attestation.source_station_id != receipt.source_id
        || attestation.claim_authority_ref != receipt.claim_authority_ref
        || attestation.claimed_at != receipt.claimed_at
        || attestation.expires_at
            != record
                .expires_at
                .min(receipt.expires_at)
                .min(request.expires_at)
        || attestation.leaf_allocation_digest != request.leaf_allocation_digest
        || attestation.target_membership_commit_id != request.target_membership_commit_id
        || attestation.effective_scope != request.effective_scope
        || attestation.intended_realm_id != request.intended_realm_id
        || attestation.mls_group_id != request.mls_group_id
        || request
            .requester_account_id
            .as_ref()
            .is_some_and(|id| attestation.requester_actor_id.as_account_id() != Some(id))
        || request
            .requester_actor_id
            .as_ref()
            .is_some_and(|id| &attestation.requester_actor_id != id)
    {
        return Err(WireError::Protocol(
            "portable claim differs from its batch, original request or endpoint record".into(),
        ));
    }
    Ok(())
}
