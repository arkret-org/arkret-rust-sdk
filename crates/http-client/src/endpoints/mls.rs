//! Typed MLS historical authority operations.

use arkret_models_collaboration::mls_group_state_material::{
    MlsGroupStateMaterialRequestBody, MlsGroupStateMaterialResponseBody,
    MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_models_collaboration::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRosterAuthorityReadRequestBody,
    MlsRosterAuthorityReadResponseBody,
};
use arkret_wire::{
    PATH_PEER_MLS_CLAIM_FINALITY, PATH_PEER_MLS_GROUP_STATE_MATERIAL,
    PATH_PEER_MLS_ROSTER_AUTHORITY, PATH_SELF_MLS_GROUP_STATE_MATERIAL,
    PATH_SELF_MLS_ROSTER_AUTHORITY,
};

use crate::{Client, Result, reject_path_segment};

impl Client {
    /// Pre-register or issue C's private receipt for one exact signed membership proposal.
    pub async fn self_mls_issue_join_receipt(
        &self,
        request: &arkret_wire::MlsJoinReceiptIssueRequestBody,
    ) -> Result<arkret_wire::MlsJoinReceiptIssueResponseBody> {
        use arkret_wire::{
            MlsJoinReceiptIssueRequestBody as Request, MlsJoinReceiptIssueResponseBody as Response,
        };
        let (event, reservation) = request.originals();
        reservation
            .verify_member_event(event)
            .map_err(|e| crate::Error::Protocol(e.to_string()))?;
        let response: Response = self
            .post("/_arkret/self/mls/join-receipts/issue", request)
            .await?;
        let exact = match (request, &response) {
            (
                Request::Reserve { reservation, .. },
                Response::Reserved {
                    reservation: returned,
                },
            ) => returned == reservation,
            (Request::Issue { commitment, .. }, Response::Issued { admission_receipt }) => {
                &admission_receipt.commitment == commitment.as_ref()
            }
            _ => false,
        };
        if !exact {
            return Err(crate::Error::Protocol(
                "join receipt response differs from the requested stage or original".into(),
            ));
        }
        Ok(response)
    }

    /// Recover H's authority to retire the original package private key.
    /// Operation: `ak.self.keys.keypackages.read.disposal.v1`.
    pub async fn self_keypackage_disposal(
        &self,
        request: &arkret_wire::KeyPackageDisposalRequestBody,
    ) -> Result<arkret_wire::KeyPackageDisposalResponseBody> {
        self.post(arkret_wire::PATH_SELF_KEYPACKAGE_DISPOSAL, request)
            .await
    }

    /// Observe a prepared episode's narrow cleanup result. The host verifies
    /// both signatures, native qualification and first acceptance separately.
    /// Operation: `ak.self.mls.command.reconcile_recovery_scope.v1`.
    pub async fn self_mls_reconcile_recovery_scope(
        &self,
        request: &arkret_models_crypto::ContentRecoveryScopeCleanupRequestBody,
    ) -> Result<arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody> {
        request.validate()?;
        let result: arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody = self
            .post(arkret_wire::PATH_SELF_MLS_RECOVERY_SCOPE_CLEANUP, request)
            .await?;
        result.validate_for_request(request)?;
        Ok(result)
    }

    /// Registered Station-to-governor command. Decoding its result does not
    /// prove native retention, migration rights or a durable endpoint fence.
    /// Operation: `ak.peer.mls.command.reconcile_recovery_scope.v1`.
    pub async fn peer_mls_reconcile_recovery_scope(
        &self,
        request: &arkret_models_collaboration::content_history::ContentRecoveryScopeCleanupSource,
    ) -> Result<arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody> {
        request.validate_shape()?;
        let result: arkret_models_crypto::ContentRecoveryScopeCleanupResponseBody = self
            .post(arkret_wire::PATH_PEER_MLS_RECOVERY_SCOPE_CLEANUP, request)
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
            .get(&format!(
                "/_arkret/self/mls/content-recoveries/{authorization_event_ref}"
            ))
            .await?;
        outcome.validate_for_authorization(authorization_event_ref)?;
        Ok(outcome)
    }

    /// Stage recipient-sealed bytes under this prepared Agent replacement.
    /// Operation: `ak.self.mls.content_recovery.command.stage_manifest.v1`.
    pub async fn stage_agent_recovery_manifest(
        &self,
        authorization: &arkret_wire::EventId,
        sealed_bytes: &[u8],
    ) -> Result<arkret_wire::BlobRef> {
        reject_path_segment(authorization.as_str())?;
        let request = arkret_models_crypto::SealedManifestWrite {
            sealed_bytes_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(sealed_bytes),
            )
            .map_err(|e| crate::Error::Protocol(e.to_string()))?,
        };
        let result: arkret_models_crypto::SealedManifestAddress = self
            .put(
                &format!("/_arkret/self/mls/content-recoveries/{authorization}/manifest"),
                &request,
            )
            .await?;
        if result.sealed_manifest_ref.as_str()
            != format!(
                "ak:blob:sha256:{}",
                arkret_canonical::sha256_hex(sealed_bytes)
            )
        {
            return Err(crate::Error::Protocol(
                "staged manifest address differs from its bytes".into(),
            ));
        }
        Ok(result.sealed_manifest_ref)
    }

    /// Fetch accepted Genesis public material as an authorized member through
    /// the caller's Account Station. The peer route is Station-only.
    pub async fn self_mls_group_state_material(
        &self,
        request: &MlsMemberGroupStateMaterialReadRequestBody,
    ) -> Result<MlsGroupStateMaterialResponseBody> {
        request.validate()?;
        let outcome: MlsGroupStateMaterialResponseBody = self
            .post(PATH_SELF_MLS_GROUP_STATE_MATERIAL, request)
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
            .post(PATH_PEER_MLS_GROUP_STATE_MATERIAL, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Query the current governing Station about one claim H originally signed.
    pub async fn peer_mls_claim_finality(
        &self,
        request: &arkret_wire::MlsClaimFinalityRequestBody,
    ) -> Result<arkret_wire::MlsClaimFinalityResponseBody> {
        request.claim_attestation.validate_shape()?;
        self.post(PATH_PEER_MLS_CLAIM_FINALITY, request).await
    }

    /// Fetch one signed page from the current governance Station.
    pub async fn peer_mls_roster_authority(
        &self,
        request: &MlsRosterAuthorityReadRequestBody,
    ) -> Result<MlsRosterAuthorityReadResponseBody> {
        request.validate()?;
        let page: MlsRosterAuthorityReadResponseBody =
            self.post(PATH_PEER_MLS_ROSTER_AUTHORITY, request).await?;
        page.validate_continuation()?;
        Ok(page)
    }

    /// Fetch one signed page through the caller's Account Station.
    pub async fn self_mls_roster_authority(
        &self,
        request: &MlsMemberRosterAuthorityReadRequestBody,
    ) -> Result<
        arkret_models_collaboration::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody,
    > {
        request.validate()?;
        let page: arkret_models_collaboration::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody =
            self.post(PATH_SELF_MLS_ROSTER_AUTHORITY, request).await?;
        page.roster.validate_continuation()?;
        Ok(page)
    }
}
