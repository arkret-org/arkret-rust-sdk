// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Entries: registered=195

fn allowed(operation: ServiceOperationId) -> u8 {
    match operation {
        ServiceOperationId::EdgeAppletProtocolResourceGetV1
        | ServiceOperationId::EdgeAppletReadDescribeV1
        | ServiceOperationId::FindDirectoryReadDescribeV1
        | ServiceOperationId::GateAccountErasureRequestCommandRecoverV1
        | ServiceOperationId::GateStationEndpointReconfirmationCommandExchangeV1
        | ServiceOperationId::OpenDevicePairingReadStatusV1
        | ServiceOperationId::OpenInviteLocatorReadResolveV1
        | ServiceOperationId::OpenMimiProviderDirectoryResourceGetV1
        | ServiceOperationId::OpenPrincipalResolutionResourceGetV1
        | ServiceOperationId::OpenRealmAuthorityBundleReadResolveV1
        | ServiceOperationId::OpenServiceResolutionResourceGetV1
        | ServiceOperationId::RootIdentityReadDescribeV1
        | ServiceOperationId::ServerReadDescribeV1 => ANONYMOUS,
        ServiceOperationId::OpenDevicePairingReadResolveV1 => ANONYMOUS | SESSION,
        ServiceOperationId::SelfBlobResourceGetV1 | ServiceOperationId::SelfBlobResourceHeadV1 => {
            MANAGED | PRESIGN | SERVICE | SESSION
        }
        ServiceOperationId::SelfCommittedEventResourceGetV1
        | ServiceOperationId::SelfCommittedEventStreamSubscribeV1
        | ServiceOperationId::SelfCurrentStateReadExactV1
        | ServiceOperationId::SelfEventsCommandSubmitV1
        | ServiceOperationId::SelfKeysKeypackagesCommandClaimV1
        | ServiceOperationId::SelfKeysKeypackagesCommandConsumeV1
        | ServiceOperationId::SelfRealmStateSnapshotHeadReadResolveV1
        | ServiceOperationId::SelfRealmStateSnapshotResourceGetV1 => MANAGED | SERVICE | SESSION,
        ServiceOperationId::SelfBlobCommandPresignV1
        | ServiceOperationId::SelfBlobCommandUploadV1
        | ServiceOperationId::SelfCommittedEventReadScanV1
        | ServiceOperationId::SelfDeviceMessagesCommandAckV1
        | ServiceOperationId::SelfDeviceMessagesReadListV1
        | ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1
        | ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1
        | ServiceOperationId::SelfKeysKeypackagesCommandRevokeV1
        | ServiceOperationId::SelfKeysKeypackagesCommandUploadV1
        | ServiceOperationId::SelfMlsGroupStateMaterialReadResolveV1
        | ServiceOperationId::SelfMlsRemovalTargetReadResolveV1
        | ServiceOperationId::SelfMlsRosterAuthorityReadResolveV1
        | ServiceOperationId::SelfSignerKeysReadResolveV1 => MANAGED | SESSION,
        ServiceOperationId::EdgeAppletActorReadResolveV1
        | ServiceOperationId::EdgeAppletAuthorityMaterialReadResolveV1
        | ServiceOperationId::EdgeAppletConfigurationCommandExecuteV1
        | ServiceOperationId::EdgeAppletGhostReadResolveV1
        | ServiceOperationId::EdgeAppletReadPingV1
        | ServiceOperationId::EdgeAppletRealmReadResolveV1
        | ServiceOperationId::EdgeAppletThirdPartyLocationReadResolveV1
        | ServiceOperationId::EdgeAppletTransactionCommandSubmitV1
        | ServiceOperationId::EdgeCaptureBlobCommandUploadV1
        | ServiceOperationId::EdgePushCommandNotifyV1
        | ServiceOperationId::EdgePushRegistrationCommandApplyV1
        | ServiceOperationId::FindDirectoryRealmReadResolveV1
        | ServiceOperationId::FindDirectoryRealmReadSearchV1
        | ServiceOperationId::OpenMimiIdentifierReadLookupV1
        | ServiceOperationId::PeerAccountStatusCommandSubmitV1
        | ServiceOperationId::PeerAccountStatusReadResolveV1
        | ServiceOperationId::PeerAgentActionRequestCommandSettleV1
        | ServiceOperationId::PeerAppletConfigurationCommandSubmitV1
        | ServiceOperationId::PeerCallInvitationCommandRelayV1
        | ServiceOperationId::PeerCallInvitationAdmissionReadResolveV1
        | ServiceOperationId::PeerCallMediaTokenExchangeIssueV1
        | ServiceOperationId::PeerCommittedEventReadScanV1
        | ServiceOperationId::PeerConsentCommandProxyV1
        | ServiceOperationId::PeerConsentCommandRequestV1
        | ServiceOperationId::PeerConsentEffectCommandPublishV1
        | ServiceOperationId::PeerConsentReadCurrentV1
        | ServiceOperationId::PeerContactCommandSubmitV1
        | ServiceOperationId::PeerCurrentStateReadExactV1
        | ServiceOperationId::PeerErasureReceiptCommandSubmitV1
        | ServiceOperationId::PeerErasureReceiptResourceGetV1
        | ServiceOperationId::PeerEventsCommandSubmitV1
        | ServiceOperationId::PeerInvitesCommandSubmitV1
        | ServiceOperationId::PeerKeysKeypackageClaimReadResolveV1
        | ServiceOperationId::PeerKeysKeypackagesCommandClaimV1
        | ServiceOperationId::PeerKeysReadLookupV1
        | ServiceOperationId::PeerMimiConsentCommandRequestV1
        | ServiceOperationId::PeerMimiConsentCommandUpdateV1
        | ServiceOperationId::PeerMimiKeyMaterialExchangeRequestV1
        | ServiceOperationId::PeerMimiMediaCommandProxyDownloadV1
        | ServiceOperationId::PeerMimiMessageCommandSubmitV1
        | ServiceOperationId::PeerMimiStrandCommandNotifyV1
        | ServiceOperationId::PeerMimiStrandCommandUpdateV1
        | ServiceOperationId::PeerMlsClaimFinalityReadResolveV1
        | ServiceOperationId::PeerMlsFirstLeafCommandReconcileV1
        | ServiceOperationId::PeerMlsGroupStateMaterialReadResolveV1
        | ServiceOperationId::PeerMlsRecoveryScopeCommandReconcileV1
        | ServiceOperationId::PeerMlsRemovalTargetReadResolveV1
        | ServiceOperationId::PeerMlsRosterAuthorityReadResolveV1
        | ServiceOperationId::PeerRealmActorMaterialReadResolveV1
        | ServiceOperationId::PeerRealmAuthorityCommandHandoffV1
        | ServiceOperationId::PeerRealmJoinReadBootstrapV1
        | ServiceOperationId::PeerRealmJoinReadPreviewV1
        | ServiceOperationId::PeerSignalCommandRelayV1
        | ServiceOperationId::RootIdentityDidOperationCommandSubmitV1
        | ServiceOperationId::RootIdentityDocumentReadResolveV1
        | ServiceOperationId::RootIdentityLogReadListV1
        | ServiceOperationId::RootIdentityOrganizationRegistrationCommandEnsureV1
        | ServiceOperationId::RootIdentityOrganizationRegistrationCommandPrepareV1
        | ServiceOperationId::RootIdentityOrganizationRegistrationCommandRevokeV1
        | ServiceOperationId::RootIdentityOrganizationRegistrationResourceGetV1
        | ServiceOperationId::RootIdentityReadResolveV1
        | ServiceOperationId::RootIdentityReceiptReadListV1
        | ServiceOperationId::RootIdentityServiceRegistrationCommandEnsureV1
        | ServiceOperationId::RootIdentityServiceRegistrationReadResolveV1 => SERVICE,
        ServiceOperationId::SelfAgentResourceGetV1
        | ServiceOperationId::SelfRealmActorMaterialReadResolveV1
        | ServiceOperationId::SelfSecurityTransactionResourceGetV1 => SERVICE | SESSION,
        ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1
        | ServiceOperationId::EdgePushDeviceRegistrationCommandUnregisterV1
        | ServiceOperationId::GateAccountAuthenticationHandoffExchangeCreateV1
        | ServiceOperationId::GateAccountCommandLogoutV1
        | ServiceOperationId::GateAccountCommandRegisterV1
        | ServiceOperationId::GateAccountDevicePairingCommandApproveV1
        | ServiceOperationId::GateAccountDevicePairingCommandClaimCodeV1
        | ServiceOperationId::GateAccountDevicePairingCommandCreateV1
        | ServiceOperationId::GateAccountDeviceRevokeApprovalCommandIssueV1
        | ServiceOperationId::GateAccountErasureRequestCommandCreateV1
        | ServiceOperationId::GateAccountErasureRequestResourceGetV1
        | ServiceOperationId::GateAccountIdentityCreationCommandAbandonV1
        | ServiceOperationId::GateAccountReadOnboardingV1
        | ServiceOperationId::GateAccountRecoveryCompletionGrantCommandIssueV1
        | ServiceOperationId::GateAccountRecoveryPolicyApprovalCommandIssueV1
        | ServiceOperationId::GateAccountSessionGrantCommandIssueV1
        | ServiceOperationId::GateAccountSessionGrantCommandRefreshV1
        | ServiceOperationId::GateAccountSessionGrantCommandRevokeV1
        | ServiceOperationId::SelfAccountCurrentPrincipalResourceGetV1
        | ServiceOperationId::SelfAccountReadViewerV1
        | ServiceOperationId::SelfAccountStreamSubscribeV1
        | ServiceOperationId::SelfAccountDataEntryCommandDismissV1
        | ServiceOperationId::SelfAccountDataReadListV1
        | ServiceOperationId::SelfAccountDataResourceGetV1
        | ServiceOperationId::SelfActorPrivateEventsCommandSubmitV1
        | ServiceOperationId::SelfActorProfileReadResolveV1
        | ServiceOperationId::SelfAgentActionRequestCommandSettleV1
        | ServiceOperationId::SelfAgentActionRequestReadListV1
        | ServiceOperationId::SelfAgentCommandProvisionV1
        | ServiceOperationId::SelfAgentParticipationResourceGetV1
        | ServiceOperationId::SelfAgentReadListV1
        | ServiceOperationId::SelfAppletCommandInstallV1
        | ServiceOperationId::SelfAppletCommandRevokeV1
        | ServiceOperationId::SelfAppletConfigurationCommandSubmitV1
        | ServiceOperationId::SelfAppletInstallReadPreviewV1
        | ServiceOperationId::SelfAppletRevokeReadPreviewV1
        | ServiceOperationId::SelfAuthzEffectiveGrantReadResolveV1
        | ServiceOperationId::SelfCallIceConfigurationReadResolveV1
        | ServiceOperationId::SelfCallInvitationCommandSendV1
        | ServiceOperationId::SelfCallMediaTokenExchangeIssueV1
        | ServiceOperationId::SelfCommittedEventDeliveryStatusResourceGetV1
        | ServiceOperationId::SelfConsentCommandRequestV1
        | ServiceOperationId::SelfConsentReadCurrentV1
        | ServiceOperationId::SelfConsentReadListV1
        | ServiceOperationId::SelfContactCommandRejectV1
        | ServiceOperationId::SelfContactCommandRequestV1
        | ServiceOperationId::SelfContactCommandRespondV1
        | ServiceOperationId::SelfContactCommandTombstoneV1
        | ServiceOperationId::SelfContactPrestateReadResolveV1
        | ServiceOperationId::SelfContactReadListV1
        | ServiceOperationId::SelfContactScopeCommandUpdateV1
        | ServiceOperationId::SelfDeviceMessagesCommandSendV1
        | ServiceOperationId::SelfDirectConversationReadResolveV1
        | ServiceOperationId::SelfEndpointReconfirmationCommandRegisterV1
        | ServiceOperationId::SelfIdentityResolutionAuditReadListV1
        | ServiceOperationId::SelfInviteLocatorCommandIssueV1
        | ServiceOperationId::SelfInviteLocatorCommandRevokeV1
        | ServiceOperationId::SelfInviteLocatorReadListV1
        | ServiceOperationId::SelfInviteReceivePolicyResourceGetV1
        | ServiceOperationId::SelfInviteReceivePolicyResourceReplaceV1
        | ServiceOperationId::SelfInvitesCommandDispatchV1
        | ServiceOperationId::SelfKeysBackupCommandEraseV1
        | ServiceOperationId::SelfKeysBackupCommandUnlockV1
        | ServiceOperationId::SelfKeysBackupDeleteChallengeCommandIssueV1
        | ServiceOperationId::SelfKeysBackupReadListV1
        | ServiceOperationId::SelfKeysBackupResourceReplaceV1
        | ServiceOperationId::SelfKeysBackupUnlockChallengeCommandIssueV1
        | ServiceOperationId::SelfKeysReadLookupV1
        | ServiceOperationId::SelfMediaServiceBindingReadResolveV1
        | ServiceOperationId::SelfMlsContentRecoveryResourceGetV1
        | ServiceOperationId::SelfMlsFirstLeafCommandReconcileV1
        | ServiceOperationId::SelfMlsRecoveryScopeCommandReconcileV1
        | ServiceOperationId::SelfReadCursorReadListV1
        | ServiceOperationId::SelfRealmContentReadSearchV1
        | ServiceOperationId::SelfRealmJoinCommandPrepareV1
        | ServiceOperationId::SelfRealmJoinReadPreviewV1
        | ServiceOperationId::SelfRealmLinkReadListV1
        | ServiceOperationId::SelfRealmOrganizationReadListV1
        | ServiceOperationId::SelfRealmStreamReadListV1
        | ServiceOperationId::SelfRecoveryPolicyResourceGetV1
        | ServiceOperationId::SelfRecoverySessionCommandCreateV1
        | ServiceOperationId::SelfRecoverySessionProofCommandSubmitV1
        | ServiceOperationId::SelfRecoverySessionResourceGetV1
        | ServiceOperationId::SelfSecurityTransactionCommandCreateV1
        | ServiceOperationId::SelfSidecarCommandEnsureV1
        | ServiceOperationId::SelfSidecarReadListV1
        | ServiceOperationId::SelfSidecarResourceGetV1
        | ServiceOperationId::SelfSignalCommandSendV1
        | ServiceOperationId::SelfSignalStreamSubscribeV1
        | ServiceOperationId::SelfSpaceReadListV1
        | ServiceOperationId::SelfStrandReadListV1 => SESSION,
    }
}
