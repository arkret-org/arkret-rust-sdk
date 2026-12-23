//! Typed MLS historical authority operations.

use arkret_models_kernel::mls_group_state_material::{
    MlsGroupStateMaterialRequestBody, MlsGroupStateMaterialResponseBody,
    MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRemovalTargetsReadRequestBody,
    MlsRemovalTargetsReadResponseBody, MlsRosterAuthorityReadRequestBody,
    MlsRosterAuthorityReadResponseBody,
};
use arkret_wire::ServiceOperationId as Operation;

use crate::request::bind;
use crate::{Client, Result, reject_path_segment};

impl Client {
    /// Recover H's authority to retire the original package private key.
    /// Operation: `ak.self.keys.keypackage_disposal.read.resolve.v1`.
    pub async fn self_keypackage_disposal(
        &self,
        request: &arkret_wire::KeyPackageDisposalRequestBody,
    ) -> Result<arkret_wire::KeyPackageDisposalResponseBody> {
        self.send_operation(Operation::SelfKeysKeypackageDisposalReadResolveV1, request)
            .await
    }

    /// Observe a prepared episode's narrow cleanup result. The host verifies
    /// both signatures, native qualification and first acceptance separately.
    /// Operation: `ak.self.mls.recovery_scope.command.reconcile.v1`.
    pub async fn self_mls_reconcile_recovery_scope(
        &self,
        request: &arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
    ) -> Result<arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody> {
        request.validate()?;
        let result: arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody = self
            .send_operation(Operation::SelfMlsRecoveryScopeCommandReconcileV1, request)
            .await?;
        result.validate_for_request(request)?;
        Ok(result)
    }

    /// Registered Station-to-governor command. Decoding its result does not
    /// prove native retention, migration rights or a durable endpoint fence.
    /// Operation: `ak.peer.mls.recovery_scope.command.reconcile.v1`.
    pub async fn peer_mls_reconcile_recovery_scope(
        &self,
        request: &arkret_models_kernel::content_history::ContentRecoveryScopeCleanupSource,
    ) -> Result<arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody> {
        request.validate_shape()?;
        let result: arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody = self
            .send_operation(Operation::PeerMlsRecoveryScopeCommandReconcileV1, request)
            .await?;
        result.validate_for_source(&request.attestation)?;
        Ok(result)
    }

    /// Observe inventory preparation for an already accepted native replacement.
    /// Callers bind the result to their qualified episode before using its private Blob.
    pub async fn self_mls_content_recovery(
        &self,
        authorization_event_ref: &arkret_wire::EventId,
    ) -> Result<arkret_models_crypto::ContentRecoveryPreparation> {
        reject_path_segment(authorization_event_ref.as_str())?;
        let outcome: arkret_models_crypto::ContentRecoveryPreparation = self
            .get_operation(bind(
                Operation::SelfMlsContentRecoveryResourceGetV1,
                authorization_event_ref,
            )?)
            .await?;
        outcome.validate_for_authorization(authorization_event_ref)?;
        Ok(outcome)
    }

    /// Fetch accepted Genesis public material as an authorized member through
    /// the caller's Account Station. The peer route is Station-only.
    pub async fn self_mls_group_state_material(
        &self,
        request: &MlsMemberGroupStateMaterialReadRequestBody,
    ) -> Result<MlsGroupStateMaterialResponseBody> {
        request.validate()?;
        let outcome: MlsGroupStateMaterialResponseBody = self
            .send_operation(Operation::SelfMlsGroupStateMaterialReadResolveV1, request)
            .await?;
        outcome.validate_for_request(&request.as_peer_request())?;
        Ok(outcome)
    }

    /// Fetch exact public GroupInfo/tree bytes for one accepted MLS Genesis.
    pub async fn peer_mls_group_state_material(
        &self,
        request: &MlsGroupStateMaterialRequestBody,
    ) -> Result<MlsGroupStateMaterialResponseBody> {
        request.validate()?;
        let outcome: MlsGroupStateMaterialResponseBody = self
            .send_operation(Operation::PeerMlsGroupStateMaterialReadResolveV1, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Query `ak.peer.mls.join_finality.read.resolve.v1` as the original reservation issuer.
    /// Authenticate a terminal receipt against the current governor before releasing any retained
    /// claim material.
    pub async fn peer_mls_join_finality(
        &self,
        request: &arkret_wire::MlsJoinFinalityRequestBody,
    ) -> Result<arkret_wire::MlsJoinFinalityResponseBody> {
        request.validate()?;
        let result: arkret_wire::MlsJoinFinalityResponseBody = self
            .send_operation(Operation::PeerMlsJoinFinalityReadResolveV1, request)
            .await?;
        result.validate_for_request(request)?;
        Ok(result)
    }

    /// Query the current governing Station about one claim H originally signed.
    pub async fn peer_mls_claim_finality(
        &self,
        request: &arkret_wire::MlsClaimFinalityRequestBody,
    ) -> Result<arkret_wire::MlsClaimFinalityResponseBody> {
        request.claim_attestation.validate_shape()?;
        self.send_operation(Operation::PeerMlsClaimFinalityReadResolveV1, request)
            .await
    }

    /// Fetch one signed page from the current governance Station.
    pub async fn peer_mls_roster_authority(
        &self,
        request: &MlsRosterAuthorityReadRequestBody,
    ) -> Result<MlsRosterAuthorityReadResponseBody> {
        request.validate()?;
        let page: MlsRosterAuthorityReadResponseBody = self
            .send_operation(Operation::PeerMlsRosterAuthorityReadResolveV1, request)
            .await?;
        page.validate_continuation()?;
        Ok(page)
    }

    /// Fetch one signed page through the caller's Account Station.
    pub async fn self_mls_roster_authority(
        &self,
        request: &MlsMemberRosterAuthorityReadRequestBody,
    ) -> Result<arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody>
    {
        request.validate()?;
        let page: arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody =
            self.send_operation(Operation::SelfMlsRosterAuthorityReadResolveV1, request).await?;
        page.roster.validate_continuation()?;
        Ok(page)
    }

    /// Obtain a restricted projection. Verify the governor signature and the
    /// local winning tree before deriving any Remove.
    pub async fn self_mls_removal_targets(
        &self,
        request: &MlsRemovalTargetsReadRequestBody,
    ) -> Result<MlsRemovalTargetsReadResponseBody> {
        request.validate()?;
        let response: MlsRemovalTargetsReadResponseBody = self
            .send_operation(Operation::SelfMlsRemovalTargetReadResolveV1, request)
            .await?;
        response.validate_for_request(request)?;
        Ok(response)
    }

    /// Obtain a restricted projection. Verify the governor signature and the
    /// local winning tree before deriving any Remove.
    pub async fn peer_mls_removal_targets(
        &self,
        request: &MlsRemovalTargetsReadRequestBody,
    ) -> Result<MlsRemovalTargetsReadResponseBody> {
        request.validate()?;
        let response: MlsRemovalTargetsReadResponseBody = self
            .send_operation(Operation::PeerMlsRemovalTargetReadResolveV1, request)
            .await?;
        response.validate_for_request(request)?;
        Ok(response)
    }

    /// Register target consent or retrieve it as a current committer via
    /// ak.self.mls.first_leaf.command.reconcile.v1.
    pub async fn self_mls_first_leaf(
        &self,
        request: &arkret_wire::MlsFirstLeafRequestBody,
    ) -> Result<arkret_wire::MlsLeafAllocation> {
        request.validate()?;
        let leaf: arkret_wire::MlsLeafAllocation = self
            .send_operation(Operation::SelfMlsFirstLeafCommandReconcileV1, request)
            .await?;
        request.validate_response(&leaf)?;
        Ok(leaf)
    }

    /// Register target consent or retrieve it as a current committer via
    /// ak.peer.mls.first_leaf.command.reconcile.v1.
    pub async fn peer_mls_first_leaf(
        &self,
        request: &arkret_wire::MlsFirstLeafRequestBody,
    ) -> Result<arkret_wire::MlsLeafAllocation> {
        request.validate()?;
        let leaf: arkret_wire::MlsLeafAllocation = self
            .send_operation(Operation::PeerMlsFirstLeafCommandReconcileV1, request)
            .await?;
        request.validate_response(&leaf)?;
        Ok(leaf)
    }
}
