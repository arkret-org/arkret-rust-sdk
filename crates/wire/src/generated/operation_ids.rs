// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Entries: registered=195

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum ServiceOperationId {
    EdgeAppletActorReadResolveV1,
    EdgeAppletAuthorityMaterialReadResolveV1,
    EdgeAppletConfigurationCommandExecuteV1,
    EdgeAppletGhostReadResolveV1,
    EdgeAppletProtocolResourceGetV1,
    EdgeAppletReadDescribeV1,
    EdgeAppletReadPingV1,
    EdgeAppletRealmReadResolveV1,
    EdgeAppletThirdPartyLocationReadResolveV1,
    EdgeAppletTransactionCommandSubmitV1,
    EdgeCaptureBlobCommandUploadV1,
    EdgePushCommandNotifyV1,
    EdgePushDeviceRegistrationCommandRegisterV1,
    EdgePushDeviceRegistrationCommandUnregisterV1,
    EdgePushRegistrationCommandApplyV1,
    FindDirectoryReadDescribeV1,
    FindDirectoryRealmReadResolveV1,
    FindDirectoryRealmReadSearchV1,
    GateAccountAuthenticationHandoffExchangeCreateV1,
    GateAccountCommandLogoutV1,
    GateAccountCommandRegisterV1,
    GateAccountDevicePairingCommandApproveV1,
    GateAccountDevicePairingCommandClaimCodeV1,
    GateAccountDevicePairingCommandCreateV1,
    GateAccountErasureRequestCommandCreateV1,
    GateAccountErasureRequestCommandRecoverV1,
    GateAccountErasureRequestResourceGetV1,
    GateAccountIdentityCreationCommandAbandonV1,
    GateAccountReadOnboardingV1,
    GateAccountRecoveryCompletionGrantCommandIssueV1,
    GateAccountRecoveryPolicyApprovalCommandIssueV1,
    GateAccountSecurityRotationApprovalCommandIssueV1,
    GateAccountSessionGrantCommandIssueV1,
    GateAccountSessionGrantCommandRefreshV1,
    GateAccountSessionGrantCommandRevokeV1,
    GateStationEndpointReconfirmationCommandExchangeV1,
    OpenDevicePairingReadResolveV1,
    OpenDevicePairingReadStatusV1,
    OpenInviteLocatorReadResolveV1,
    OpenMimiIdentifierReadLookupV1,
    OpenMimiProviderDirectoryResourceGetV1,
    OpenPrincipalResolutionResourceGetV1,
    OpenRealmAuthorityBundleReadResolveV1,
    OpenServiceResolutionResourceGetV1,
    PeerAccountStatusCommandSubmitV1,
    PeerAccountStatusReadResolveV1,
    PeerAgentActionRequestCommandSettleV1,
    PeerAppletConfigurationCommandSubmitV1,
    PeerCallInvitationCommandRelayV1,
    PeerCallInvitationAdmissionReadResolveV1,
    PeerCallMediaTokenExchangeIssueV1,
    PeerCommittedEventReadScanV1,
    PeerConsentCommandProxyV1,
    PeerConsentCommandRequestV1,
    PeerConsentEffectCommandPublishV1,
    PeerConsentReadCurrentV1,
    PeerContactCommandSubmitV1,
    PeerCurrentStateReadExactV1,
    PeerErasureReceiptCommandSubmitV1,
    PeerErasureReceiptResourceGetV1,
    PeerEventsCommandSubmitV1,
    PeerInvitesCommandSubmitV1,
    PeerKeysKeypackageClaimReadResolveV1,
    PeerKeysKeypackagesCommandClaimV1,
    PeerKeysReadLookupV1,
    PeerMimiConsentCommandRequestV1,
    PeerMimiConsentCommandUpdateV1,
    PeerMimiKeyMaterialExchangeRequestV1,
    PeerMimiMediaCommandProxyDownloadV1,
    PeerMimiMessageCommandSubmitV1,
    PeerMimiStrandCommandNotifyV1,
    PeerMimiStrandCommandUpdateV1,
    PeerMlsClaimFinalityReadResolveV1,
    PeerMlsGroupStateMaterialReadResolveV1,
    PeerMlsJoinFinalityReadResolveV1,
    PeerMlsRecoveryScopeCommandReconcileV1,
    PeerMlsRemovalTargetReadResolveV1,
    PeerMlsRosterAuthorityReadResolveV1,
    PeerRealmActorMaterialReadResolveV1,
    PeerRealmAuthorityCommandHandoffV1,
    PeerRealmJoinReadBootstrapV1,
    PeerRealmJoinReadPreviewV1,
    PeerSignalCommandRelayV1,
    RootIdentityDidOperationCommandSubmitV1,
    RootIdentityDocumentReadResolveV1,
    RootIdentityLogReadListV1,
    RootIdentityOrganizationRegistrationCommandEnsureV1,
    RootIdentityOrganizationRegistrationCommandPrepareV1,
    RootIdentityOrganizationRegistrationCommandRevokeV1,
    RootIdentityOrganizationRegistrationResourceGetV1,
    RootIdentityReadDescribeV1,
    RootIdentityReadResolveV1,
    RootIdentityReceiptReadListV1,
    RootIdentityServiceRegistrationCommandEnsureV1,
    RootIdentityServiceRegistrationReadResolveV1,
    SelfAccountCurrentPrincipalResourceGetV1,
    SelfAccountReadViewerV1,
    SelfAccountStreamSubscribeV1,
    SelfAccountDataEntryCommandDismissV1,
    SelfAccountDataReadListV1,
    SelfAccountDataResourceGetV1,
    SelfActorPrivateEventsCommandSubmitV1,
    SelfActorProfileReadResolveV1,
    SelfAgentActionRequestCommandSettleV1,
    SelfAgentActionRequestReadListV1,
    SelfAgentCommandProvisionV1,
    SelfAgentParticipationResourceGetV1,
    SelfAgentReadListV1,
    SelfAgentResourceGetV1,
    SelfAppletCommandInstallV1,
    SelfAppletCommandRevokeV1,
    SelfAppletConfigurationCommandSubmitV1,
    SelfAppletInstallReadPreviewV1,
    SelfAppletRevokeReadPreviewV1,
    SelfAuthzEffectiveGrantReadResolveV1,
    SelfBlobCommandPresignV1,
    SelfBlobCommandUploadV1,
    SelfBlobResourceGetV1,
    SelfBlobResourceHeadV1,
    SelfCallIceConfigurationReadResolveV1,
    SelfCallInvitationCommandSendV1,
    SelfCallMediaTokenExchangeIssueV1,
    SelfCommittedEventDeliveryStatusResourceGetV1,
    SelfCommittedEventReadScanV1,
    SelfCommittedEventResourceGetV1,
    SelfCommittedEventStreamSubscribeV1,
    SelfConsentCommandRequestV1,
    SelfConsentReadCurrentV1,
    SelfConsentReadListV1,
    SelfContactCommandRejectV1,
    SelfContactCommandRequestV1,
    SelfContactCommandRespondV1,
    SelfContactCommandTombstoneV1,
    SelfContactPrestateReadResolveV1,
    SelfContactReadListV1,
    SelfContactScopeCommandUpdateV1,
    SelfCurrentStateReadExactV1,
    SelfDeviceMessagesCommandAckV1,
    SelfDeviceMessagesCommandSendV1,
    SelfDeviceMessagesReadListV1,
    SelfDirectConversationReadResolveV1,
    SelfEndpointReconfirmationCommandRegisterV1,
    SelfEventsCommandSubmitV1,
    SelfIdentityResolutionAuditReadListV1,
    SelfInviteLocatorCommandIssueV1,
    SelfInviteLocatorCommandRevokeV1,
    SelfInviteLocatorReadListV1,
    SelfInviteReceivePolicyResourceGetV1,
    SelfInviteReceivePolicyResourceReplaceV1,
    SelfInvitesCommandDispatchV1,
    SelfKeysBackupCommandEraseV1,
    SelfKeysBackupCommandUnlockV1,
    SelfKeysBackupDeleteChallengeCommandIssueV1,
    SelfKeysBackupReadListV1,
    SelfKeysBackupResourceReplaceV1,
    SelfKeysBackupUnlockChallengeCommandIssueV1,
    SelfKeysKeypackageClaimReadResolveV1,
    SelfKeysKeypackageDisposalReadResolveV1,
    SelfKeysKeypackagesCommandClaimV1,
    SelfKeysKeypackagesCommandConsumeV1,
    SelfKeysKeypackagesCommandRevokeV1,
    SelfKeysKeypackagesCommandUploadV1,
    SelfKeysReadLookupV1,
    SelfMediaServiceBindingReadResolveV1,
    SelfMlsContentRecoveryResourceGetV1,
    SelfMlsGroupStateMaterialReadResolveV1,
    SelfMlsJoinReceiptCommandIssueV1,
    SelfMlsRecoveryScopeCommandReconcileV1,
    SelfMlsRemovalTargetReadResolveV1,
    SelfMlsRosterAuthorityReadResolveV1,
    SelfReadCursorReadListV1,
    SelfRealmActorMaterialReadResolveV1,
    SelfRealmJoinCommandPrepareV1,
    SelfRealmJoinReadPreviewV1,
    SelfRealmLinkReadListV1,
    SelfRealmOrganizationReadListV1,
    SelfRealmStateSnapshotHeadReadResolveV1,
    SelfRealmStateSnapshotResourceGetV1,
    SelfRealmStreamReadListV1,
    SelfRecoveryPolicyResourceGetV1,
    SelfRecoverySessionCommandCreateV1,
    SelfRecoverySessionProofCommandSubmitV1,
    SelfRecoverySessionResourceGetV1,
    SelfSecurityTransactionCommandContinueV1,
    SelfSecurityTransactionCommandCreateV1,
    SelfSecurityTransactionResourceGetV1,
    SelfSidecarCommandEnsureV1,
    SelfSidecarReadListV1,
    SelfSidecarResourceGetV1,
    SelfSignalCommandSendV1,
    SelfSignalStreamSubscribeV1,
    SelfSignerKeysReadResolveV1,
    SelfSpaceReadListV1,
    SelfStrandReadListV1,
    ServerReadDescribeV1,
}

pub const REGISTERED_SERVICE_OPERATION_IDS: &[&str] = &[
    ServiceOperationId::EDGE_APPLET_ACTOR_READ_RESOLVE_V1,
    ServiceOperationId::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1,
    ServiceOperationId::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1,
    ServiceOperationId::EDGE_APPLET_GHOST_READ_RESOLVE_V1,
    ServiceOperationId::EDGE_APPLET_PROTOCOL_RESOURCE_GET_V1,
    ServiceOperationId::EDGE_APPLET_READ_DESCRIBE_V1,
    ServiceOperationId::EDGE_APPLET_READ_PING_V1,
    ServiceOperationId::EDGE_APPLET_REALM_READ_RESOLVE_V1,
    ServiceOperationId::EDGE_APPLET_THIRD_PARTY_LOCATION_READ_RESOLVE_V1,
    ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
    ServiceOperationId::EDGE_CAPTURE_BLOB_COMMAND_UPLOAD_V1,
    ServiceOperationId::EDGE_PUSH_COMMAND_NOTIFY_V1,
    ServiceOperationId::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_REGISTER_V1,
    ServiceOperationId::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_UNREGISTER_V1,
    ServiceOperationId::EDGE_PUSH_REGISTRATION_COMMAND_APPLY_V1,
    ServiceOperationId::FIND_DIRECTORY_READ_DESCRIBE_V1,
    ServiceOperationId::FIND_DIRECTORY_REALM_READ_RESOLVE_V1,
    ServiceOperationId::FIND_DIRECTORY_REALM_READ_SEARCH_V1,
    ServiceOperationId::GATE_ACCOUNT_AUTHENTICATION_HANDOFF_EXCHANGE_CREATE_V1,
    ServiceOperationId::GATE_ACCOUNT_COMMAND_LOGOUT_V1,
    ServiceOperationId::GATE_ACCOUNT_COMMAND_REGISTER_V1,
    ServiceOperationId::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_APPROVE_V1,
    ServiceOperationId::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CLAIM_CODE_V1,
    ServiceOperationId::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CREATE_V1,
    ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_CREATE_V1,
    ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_RECOVER_V1,
    ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1,
    ServiceOperationId::GATE_ACCOUNT_IDENTITY_CREATION_COMMAND_ABANDON_V1,
    ServiceOperationId::GATE_ACCOUNT_READ_ONBOARDING_V1,
    ServiceOperationId::GATE_ACCOUNT_RECOVERY_COMPLETION_GRANT_COMMAND_ISSUE_V1,
    ServiceOperationId::GATE_ACCOUNT_RECOVERY_POLICY_APPROVAL_COMMAND_ISSUE_V1,
    ServiceOperationId::GATE_ACCOUNT_SECURITY_ROTATION_APPROVAL_COMMAND_ISSUE_V1,
    ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1,
    ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_REFRESH_V1,
    ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_REVOKE_V1,
    ServiceOperationId::GATE_STATION_ENDPOINT_RECONFIRMATION_COMMAND_EXCHANGE_V1,
    ServiceOperationId::OPEN_DEVICE_PAIRING_READ_RESOLVE_V1,
    ServiceOperationId::OPEN_DEVICE_PAIRING_READ_STATUS_V1,
    ServiceOperationId::OPEN_INVITE_LOCATOR_READ_RESOLVE_V1,
    ServiceOperationId::OPEN_MIMI_IDENTIFIER_READ_LOOKUP_V1,
    ServiceOperationId::OPEN_MIMI_PROVIDER_DIRECTORY_RESOURCE_GET_V1,
    ServiceOperationId::OPEN_PRINCIPAL_RESOLUTION_RESOURCE_GET_V1,
    ServiceOperationId::OPEN_REALM_AUTHORITY_BUNDLE_READ_RESOLVE_V1,
    ServiceOperationId::OPEN_SERVICE_RESOLUTION_RESOURCE_GET_V1,
    ServiceOperationId::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_ACCOUNT_STATUS_READ_RESOLVE_V1,
    ServiceOperationId::PEER_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1,
    ServiceOperationId::PEER_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_CALL_INVITATION_COMMAND_RELAY_V1,
    ServiceOperationId::PEER_CALL_INVITATION_ADMISSION_READ_RESOLVE_V1,
    ServiceOperationId::PEER_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1,
    ServiceOperationId::PEER_COMMITTED_EVENT_READ_SCAN_V1,
    ServiceOperationId::PEER_CONSENT_COMMAND_PROXY_V1,
    ServiceOperationId::PEER_CONSENT_COMMAND_REQUEST_V1,
    ServiceOperationId::PEER_CONSENT_EFFECT_COMMAND_PUBLISH_V1,
    ServiceOperationId::PEER_CONSENT_READ_CURRENT_V1,
    ServiceOperationId::PEER_CONTACT_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_CURRENT_STATE_READ_EXACT_V1,
    ServiceOperationId::PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_ERASURE_RECEIPT_RESOURCE_GET_V1,
    ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_INVITES_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
    ServiceOperationId::PEER_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
    ServiceOperationId::PEER_KEYS_READ_LOOKUP_V1,
    ServiceOperationId::PEER_MIMI_CONSENT_COMMAND_REQUEST_V1,
    ServiceOperationId::PEER_MIMI_CONSENT_COMMAND_UPDATE_V1,
    ServiceOperationId::PEER_MIMI_KEY_MATERIAL_EXCHANGE_REQUEST_V1,
    ServiceOperationId::PEER_MIMI_MEDIA_COMMAND_PROXY_DOWNLOAD_V1,
    ServiceOperationId::PEER_MIMI_MESSAGE_COMMAND_SUBMIT_V1,
    ServiceOperationId::PEER_MIMI_STRAND_COMMAND_NOTIFY_V1,
    ServiceOperationId::PEER_MIMI_STRAND_COMMAND_UPDATE_V1,
    ServiceOperationId::PEER_MLS_CLAIM_FINALITY_READ_RESOLVE_V1,
    ServiceOperationId::PEER_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
    ServiceOperationId::PEER_MLS_JOIN_FINALITY_READ_RESOLVE_V1,
    ServiceOperationId::PEER_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
    ServiceOperationId::PEER_MLS_REMOVAL_TARGET_READ_RESOLVE_V1,
    ServiceOperationId::PEER_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
    ServiceOperationId::PEER_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
    ServiceOperationId::PEER_REALM_AUTHORITY_COMMAND_HANDOFF_V1,
    ServiceOperationId::PEER_REALM_JOIN_READ_BOOTSTRAP_V1,
    ServiceOperationId::PEER_REALM_JOIN_READ_PREVIEW_V1,
    ServiceOperationId::PEER_SIGNAL_COMMAND_RELAY_V1,
    ServiceOperationId::ROOT_IDENTITY_DID_OPERATION_COMMAND_SUBMIT_V1,
    ServiceOperationId::ROOT_IDENTITY_DOCUMENT_READ_RESOLVE_V1,
    ServiceOperationId::ROOT_IDENTITY_LOG_READ_LIST_V1,
    ServiceOperationId::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_ENSURE_V1,
    ServiceOperationId::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_PREPARE_V1,
    ServiceOperationId::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_REVOKE_V1,
    ServiceOperationId::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_RESOURCE_GET_V1,
    ServiceOperationId::ROOT_IDENTITY_READ_DESCRIBE_V1,
    ServiceOperationId::ROOT_IDENTITY_READ_RESOLVE_V1,
    ServiceOperationId::ROOT_IDENTITY_RECEIPT_READ_LIST_V1,
    ServiceOperationId::ROOT_IDENTITY_SERVICE_REGISTRATION_COMMAND_ENSURE_V1,
    ServiceOperationId::ROOT_IDENTITY_SERVICE_REGISTRATION_READ_RESOLVE_V1,
    ServiceOperationId::SELF_ACCOUNT_CURRENT_PRINCIPAL_RESOURCE_GET_V1,
    ServiceOperationId::SELF_ACCOUNT_READ_VIEWER_V1,
    ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
    ServiceOperationId::SELF_ACCOUNT_DATA_ENTRY_COMMAND_DISMISS_V1,
    ServiceOperationId::SELF_ACCOUNT_DATA_READ_LIST_V1,
    ServiceOperationId::SELF_ACCOUNT_DATA_RESOURCE_GET_V1,
    ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1,
    ServiceOperationId::SELF_ACTOR_PROFILE_READ_RESOLVE_V1,
    ServiceOperationId::SELF_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1,
    ServiceOperationId::SELF_AGENT_ACTION_REQUEST_READ_LIST_V1,
    ServiceOperationId::SELF_AGENT_COMMAND_PROVISION_V1,
    ServiceOperationId::SELF_AGENT_PARTICIPATION_RESOURCE_GET_V1,
    ServiceOperationId::SELF_AGENT_READ_LIST_V1,
    ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1,
    ServiceOperationId::SELF_APPLET_COMMAND_INSTALL_V1,
    ServiceOperationId::SELF_APPLET_COMMAND_REVOKE_V1,
    ServiceOperationId::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1,
    ServiceOperationId::SELF_APPLET_INSTALL_READ_PREVIEW_V1,
    ServiceOperationId::SELF_APPLET_REVOKE_READ_PREVIEW_V1,
    ServiceOperationId::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1,
    ServiceOperationId::SELF_BLOB_COMMAND_PRESIGN_V1,
    ServiceOperationId::SELF_BLOB_COMMAND_UPLOAD_V1,
    ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
    ServiceOperationId::SELF_BLOB_RESOURCE_HEAD_V1,
    ServiceOperationId::SELF_CALL_ICE_CONFIGURATION_READ_RESOLVE_V1,
    ServiceOperationId::SELF_CALL_INVITATION_COMMAND_SEND_V1,
    ServiceOperationId::SELF_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1,
    ServiceOperationId::SELF_COMMITTED_EVENT_DELIVERY_STATUS_RESOURCE_GET_V1,
    ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
    ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
    ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
    ServiceOperationId::SELF_CONSENT_COMMAND_REQUEST_V1,
    ServiceOperationId::SELF_CONSENT_READ_CURRENT_V1,
    ServiceOperationId::SELF_CONSENT_READ_LIST_V1,
    ServiceOperationId::SELF_CONTACT_COMMAND_REJECT_V1,
    ServiceOperationId::SELF_CONTACT_COMMAND_REQUEST_V1,
    ServiceOperationId::SELF_CONTACT_COMMAND_RESPOND_V1,
    ServiceOperationId::SELF_CONTACT_COMMAND_TOMBSTONE_V1,
    ServiceOperationId::SELF_CONTACT_PRESTATE_READ_RESOLVE_V1,
    ServiceOperationId::SELF_CONTACT_READ_LIST_V1,
    ServiceOperationId::SELF_CONTACT_SCOPE_COMMAND_UPDATE_V1,
    ServiceOperationId::SELF_CURRENT_STATE_READ_EXACT_V1,
    ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
    ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1,
    ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
    ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1,
    ServiceOperationId::SELF_ENDPOINT_RECONFIRMATION_COMMAND_REGISTER_V1,
    ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
    ServiceOperationId::SELF_IDENTITY_RESOLUTION_AUDIT_READ_LIST_V1,
    ServiceOperationId::SELF_INVITE_LOCATOR_COMMAND_ISSUE_V1,
    ServiceOperationId::SELF_INVITE_LOCATOR_COMMAND_REVOKE_V1,
    ServiceOperationId::SELF_INVITE_LOCATOR_READ_LIST_V1,
    ServiceOperationId::SELF_INVITE_RECEIVE_POLICY_RESOURCE_GET_V1,
    ServiceOperationId::SELF_INVITE_RECEIVE_POLICY_RESOURCE_REPLACE_V1,
    ServiceOperationId::SELF_INVITES_COMMAND_DISPATCH_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_ERASE_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_DELETE_CHALLENGE_COMMAND_ISSUE_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1,
    ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
    ServiceOperationId::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
    ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
    ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
    ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1,
    ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
    ServiceOperationId::SELF_KEYS_READ_LOOKUP_V1,
    ServiceOperationId::SELF_MEDIA_SERVICE_BINDING_READ_RESOLVE_V1,
    ServiceOperationId::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1,
    ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
    ServiceOperationId::SELF_MLS_JOIN_RECEIPT_COMMAND_ISSUE_V1,
    ServiceOperationId::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
    ServiceOperationId::SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1,
    ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
    ServiceOperationId::SELF_READ_CURSOR_READ_LIST_V1,
    ServiceOperationId::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
    ServiceOperationId::SELF_REALM_JOIN_COMMAND_PREPARE_V1,
    ServiceOperationId::SELF_REALM_JOIN_READ_PREVIEW_V1,
    ServiceOperationId::SELF_REALM_LINK_READ_LIST_V1,
    ServiceOperationId::SELF_REALM_ORGANIZATION_READ_LIST_V1,
    ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
    ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1,
    ServiceOperationId::SELF_REALM_STREAM_READ_LIST_V1,
    ServiceOperationId::SELF_RECOVERY_POLICY_RESOURCE_GET_V1,
    ServiceOperationId::SELF_RECOVERY_SESSION_COMMAND_CREATE_V1,
    ServiceOperationId::SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1,
    ServiceOperationId::SELF_RECOVERY_SESSION_RESOURCE_GET_V1,
    ServiceOperationId::SELF_SECURITY_TRANSACTION_COMMAND_CONTINUE_V1,
    ServiceOperationId::SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1,
    ServiceOperationId::SELF_SECURITY_TRANSACTION_RESOURCE_GET_V1,
    ServiceOperationId::SELF_SIDECAR_COMMAND_ENSURE_V1,
    ServiceOperationId::SELF_SIDECAR_READ_LIST_V1,
    ServiceOperationId::SELF_SIDECAR_RESOURCE_GET_V1,
    ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
    ServiceOperationId::SELF_SIGNAL_STREAM_SUBSCRIBE_V1,
    ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
    ServiceOperationId::SELF_SPACE_READ_LIST_V1,
    ServiceOperationId::SELF_STRAND_READ_LIST_V1,
    ServiceOperationId::SERVER_READ_DESCRIBE_V1,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurableEffectKind {
    EventLog,
    ActorPrivateEvent,
    Branched,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurableEventTarget {
    Static(&'static [&'static str]),
    Dynamic(&'static str),
    DynamicMany(&'static [&'static str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableEffectDescriptor {
    pub kind: DurableEffectKind,
    pub target: Option<DurableEventTarget>,
    pub rationale: Option<&'static str>,
    pub branch_contract_json: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceOperationDescriptor {
    pub id: ServiceOperationId,
    pub http_method: &'static str,
    pub http_path: &'static str,
    pub body_class: Option<&'static str>,
    pub max_canonical_body_bytes: Option<usize>,
    pub success_shape_kind: &'static str,
    pub idempotency_mechanism: Option<&'static str>,
    pub retry_safe: Option<bool>,
    pub request_schema_ref: Option<&'static str>,
    pub response_schema_ref: Option<&'static str>,
    pub uncertain_outcome: Option<&'static str>,
    pub durable_effect: Option<DurableEffectDescriptor>,
}

impl ServiceOperationId {
    pub const ALL: &'static [Self] = &[
        Self::EdgeAppletActorReadResolveV1,
        Self::EdgeAppletAuthorityMaterialReadResolveV1,
        Self::EdgeAppletConfigurationCommandExecuteV1,
        Self::EdgeAppletGhostReadResolveV1,
        Self::EdgeAppletProtocolResourceGetV1,
        Self::EdgeAppletReadDescribeV1,
        Self::EdgeAppletReadPingV1,
        Self::EdgeAppletRealmReadResolveV1,
        Self::EdgeAppletThirdPartyLocationReadResolveV1,
        Self::EdgeAppletTransactionCommandSubmitV1,
        Self::EdgeCaptureBlobCommandUploadV1,
        Self::EdgePushCommandNotifyV1,
        Self::EdgePushDeviceRegistrationCommandRegisterV1,
        Self::EdgePushDeviceRegistrationCommandUnregisterV1,
        Self::EdgePushRegistrationCommandApplyV1,
        Self::FindDirectoryReadDescribeV1,
        Self::FindDirectoryRealmReadResolveV1,
        Self::FindDirectoryRealmReadSearchV1,
        Self::GateAccountAuthenticationHandoffExchangeCreateV1,
        Self::GateAccountCommandLogoutV1,
        Self::GateAccountCommandRegisterV1,
        Self::GateAccountDevicePairingCommandApproveV1,
        Self::GateAccountDevicePairingCommandClaimCodeV1,
        Self::GateAccountDevicePairingCommandCreateV1,
        Self::GateAccountErasureRequestCommandCreateV1,
        Self::GateAccountErasureRequestCommandRecoverV1,
        Self::GateAccountErasureRequestResourceGetV1,
        Self::GateAccountIdentityCreationCommandAbandonV1,
        Self::GateAccountReadOnboardingV1,
        Self::GateAccountRecoveryCompletionGrantCommandIssueV1,
        Self::GateAccountRecoveryPolicyApprovalCommandIssueV1,
        Self::GateAccountSecurityRotationApprovalCommandIssueV1,
        Self::GateAccountSessionGrantCommandIssueV1,
        Self::GateAccountSessionGrantCommandRefreshV1,
        Self::GateAccountSessionGrantCommandRevokeV1,
        Self::GateStationEndpointReconfirmationCommandExchangeV1,
        Self::OpenDevicePairingReadResolveV1,
        Self::OpenDevicePairingReadStatusV1,
        Self::OpenInviteLocatorReadResolveV1,
        Self::OpenMimiIdentifierReadLookupV1,
        Self::OpenMimiProviderDirectoryResourceGetV1,
        Self::OpenPrincipalResolutionResourceGetV1,
        Self::OpenRealmAuthorityBundleReadResolveV1,
        Self::OpenServiceResolutionResourceGetV1,
        Self::PeerAccountStatusCommandSubmitV1,
        Self::PeerAccountStatusReadResolveV1,
        Self::PeerAgentActionRequestCommandSettleV1,
        Self::PeerAppletConfigurationCommandSubmitV1,
        Self::PeerCallInvitationCommandRelayV1,
        Self::PeerCallInvitationAdmissionReadResolveV1,
        Self::PeerCallMediaTokenExchangeIssueV1,
        Self::PeerCommittedEventReadScanV1,
        Self::PeerConsentCommandProxyV1,
        Self::PeerConsentCommandRequestV1,
        Self::PeerConsentEffectCommandPublishV1,
        Self::PeerConsentReadCurrentV1,
        Self::PeerContactCommandSubmitV1,
        Self::PeerCurrentStateReadExactV1,
        Self::PeerErasureReceiptCommandSubmitV1,
        Self::PeerErasureReceiptResourceGetV1,
        Self::PeerEventsCommandSubmitV1,
        Self::PeerInvitesCommandSubmitV1,
        Self::PeerKeysKeypackageClaimReadResolveV1,
        Self::PeerKeysKeypackagesCommandClaimV1,
        Self::PeerKeysReadLookupV1,
        Self::PeerMimiConsentCommandRequestV1,
        Self::PeerMimiConsentCommandUpdateV1,
        Self::PeerMimiKeyMaterialExchangeRequestV1,
        Self::PeerMimiMediaCommandProxyDownloadV1,
        Self::PeerMimiMessageCommandSubmitV1,
        Self::PeerMimiStrandCommandNotifyV1,
        Self::PeerMimiStrandCommandUpdateV1,
        Self::PeerMlsClaimFinalityReadResolveV1,
        Self::PeerMlsGroupStateMaterialReadResolveV1,
        Self::PeerMlsJoinFinalityReadResolveV1,
        Self::PeerMlsRecoveryScopeCommandReconcileV1,
        Self::PeerMlsRemovalTargetReadResolveV1,
        Self::PeerMlsRosterAuthorityReadResolveV1,
        Self::PeerRealmActorMaterialReadResolveV1,
        Self::PeerRealmAuthorityCommandHandoffV1,
        Self::PeerRealmJoinReadBootstrapV1,
        Self::PeerRealmJoinReadPreviewV1,
        Self::PeerSignalCommandRelayV1,
        Self::RootIdentityDidOperationCommandSubmitV1,
        Self::RootIdentityDocumentReadResolveV1,
        Self::RootIdentityLogReadListV1,
        Self::RootIdentityOrganizationRegistrationCommandEnsureV1,
        Self::RootIdentityOrganizationRegistrationCommandPrepareV1,
        Self::RootIdentityOrganizationRegistrationCommandRevokeV1,
        Self::RootIdentityOrganizationRegistrationResourceGetV1,
        Self::RootIdentityReadDescribeV1,
        Self::RootIdentityReadResolveV1,
        Self::RootIdentityReceiptReadListV1,
        Self::RootIdentityServiceRegistrationCommandEnsureV1,
        Self::RootIdentityServiceRegistrationReadResolveV1,
        Self::SelfAccountCurrentPrincipalResourceGetV1,
        Self::SelfAccountReadViewerV1,
        Self::SelfAccountStreamSubscribeV1,
        Self::SelfAccountDataEntryCommandDismissV1,
        Self::SelfAccountDataReadListV1,
        Self::SelfAccountDataResourceGetV1,
        Self::SelfActorPrivateEventsCommandSubmitV1,
        Self::SelfActorProfileReadResolveV1,
        Self::SelfAgentActionRequestCommandSettleV1,
        Self::SelfAgentActionRequestReadListV1,
        Self::SelfAgentCommandProvisionV1,
        Self::SelfAgentParticipationResourceGetV1,
        Self::SelfAgentReadListV1,
        Self::SelfAgentResourceGetV1,
        Self::SelfAppletCommandInstallV1,
        Self::SelfAppletCommandRevokeV1,
        Self::SelfAppletConfigurationCommandSubmitV1,
        Self::SelfAppletInstallReadPreviewV1,
        Self::SelfAppletRevokeReadPreviewV1,
        Self::SelfAuthzEffectiveGrantReadResolveV1,
        Self::SelfBlobCommandPresignV1,
        Self::SelfBlobCommandUploadV1,
        Self::SelfBlobResourceGetV1,
        Self::SelfBlobResourceHeadV1,
        Self::SelfCallIceConfigurationReadResolveV1,
        Self::SelfCallInvitationCommandSendV1,
        Self::SelfCallMediaTokenExchangeIssueV1,
        Self::SelfCommittedEventDeliveryStatusResourceGetV1,
        Self::SelfCommittedEventReadScanV1,
        Self::SelfCommittedEventResourceGetV1,
        Self::SelfCommittedEventStreamSubscribeV1,
        Self::SelfConsentCommandRequestV1,
        Self::SelfConsentReadCurrentV1,
        Self::SelfConsentReadListV1,
        Self::SelfContactCommandRejectV1,
        Self::SelfContactCommandRequestV1,
        Self::SelfContactCommandRespondV1,
        Self::SelfContactCommandTombstoneV1,
        Self::SelfContactPrestateReadResolveV1,
        Self::SelfContactReadListV1,
        Self::SelfContactScopeCommandUpdateV1,
        Self::SelfCurrentStateReadExactV1,
        Self::SelfDeviceMessagesCommandAckV1,
        Self::SelfDeviceMessagesCommandSendV1,
        Self::SelfDeviceMessagesReadListV1,
        Self::SelfDirectConversationReadResolveV1,
        Self::SelfEndpointReconfirmationCommandRegisterV1,
        Self::SelfEventsCommandSubmitV1,
        Self::SelfIdentityResolutionAuditReadListV1,
        Self::SelfInviteLocatorCommandIssueV1,
        Self::SelfInviteLocatorCommandRevokeV1,
        Self::SelfInviteLocatorReadListV1,
        Self::SelfInviteReceivePolicyResourceGetV1,
        Self::SelfInviteReceivePolicyResourceReplaceV1,
        Self::SelfInvitesCommandDispatchV1,
        Self::SelfKeysBackupCommandEraseV1,
        Self::SelfKeysBackupCommandUnlockV1,
        Self::SelfKeysBackupDeleteChallengeCommandIssueV1,
        Self::SelfKeysBackupReadListV1,
        Self::SelfKeysBackupResourceReplaceV1,
        Self::SelfKeysBackupUnlockChallengeCommandIssueV1,
        Self::SelfKeysKeypackageClaimReadResolveV1,
        Self::SelfKeysKeypackageDisposalReadResolveV1,
        Self::SelfKeysKeypackagesCommandClaimV1,
        Self::SelfKeysKeypackagesCommandConsumeV1,
        Self::SelfKeysKeypackagesCommandRevokeV1,
        Self::SelfKeysKeypackagesCommandUploadV1,
        Self::SelfKeysReadLookupV1,
        Self::SelfMediaServiceBindingReadResolveV1,
        Self::SelfMlsContentRecoveryResourceGetV1,
        Self::SelfMlsGroupStateMaterialReadResolveV1,
        Self::SelfMlsJoinReceiptCommandIssueV1,
        Self::SelfMlsRecoveryScopeCommandReconcileV1,
        Self::SelfMlsRemovalTargetReadResolveV1,
        Self::SelfMlsRosterAuthorityReadResolveV1,
        Self::SelfReadCursorReadListV1,
        Self::SelfRealmActorMaterialReadResolveV1,
        Self::SelfRealmJoinCommandPrepareV1,
        Self::SelfRealmJoinReadPreviewV1,
        Self::SelfRealmLinkReadListV1,
        Self::SelfRealmOrganizationReadListV1,
        Self::SelfRealmStateSnapshotHeadReadResolveV1,
        Self::SelfRealmStateSnapshotResourceGetV1,
        Self::SelfRealmStreamReadListV1,
        Self::SelfRecoveryPolicyResourceGetV1,
        Self::SelfRecoverySessionCommandCreateV1,
        Self::SelfRecoverySessionProofCommandSubmitV1,
        Self::SelfRecoverySessionResourceGetV1,
        Self::SelfSecurityTransactionCommandContinueV1,
        Self::SelfSecurityTransactionCommandCreateV1,
        Self::SelfSecurityTransactionResourceGetV1,
        Self::SelfSidecarCommandEnsureV1,
        Self::SelfSidecarReadListV1,
        Self::SelfSidecarResourceGetV1,
        Self::SelfSignalCommandSendV1,
        Self::SelfSignalStreamSubscribeV1,
        Self::SelfSignerKeysReadResolveV1,
        Self::SelfSpaceReadListV1,
        Self::SelfStrandReadListV1,
        Self::ServerReadDescribeV1,
    ];

    pub const EDGE_APPLET_ACTOR_READ_RESOLVE_V1: &'static str =
        "ak.edge.applet.actor.read.resolve.v1";
    pub const EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1: &'static str =
        "ak.edge.applet.authority_material.read.resolve.v1";
    pub const EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1: &'static str =
        "ak.edge.applet.configuration.command.execute.v1";
    pub const EDGE_APPLET_GHOST_READ_RESOLVE_V1: &'static str =
        "ak.edge.applet.ghost.read.resolve.v1";
    pub const EDGE_APPLET_PROTOCOL_RESOURCE_GET_V1: &'static str =
        "ak.edge.applet.protocol.resource.get.v1";
    pub const EDGE_APPLET_READ_DESCRIBE_V1: &'static str = "ak.edge.applet.read.describe.v1";
    pub const EDGE_APPLET_READ_PING_V1: &'static str = "ak.edge.applet.read.ping.v1";
    pub const EDGE_APPLET_REALM_READ_RESOLVE_V1: &'static str =
        "ak.edge.applet.realm.read.resolve.v1";
    pub const EDGE_APPLET_THIRD_PARTY_LOCATION_READ_RESOLVE_V1: &'static str =
        "ak.edge.applet.third_party_location.read.resolve.v1";
    pub const EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1: &'static str =
        "ak.edge.applet.transaction.command.submit.v1";
    pub const EDGE_CAPTURE_BLOB_COMMAND_UPLOAD_V1: &'static str =
        "ak.edge.capture_blob.command.upload.v1";
    pub const EDGE_PUSH_COMMAND_NOTIFY_V1: &'static str = "ak.edge.push.command.notify.v1";
    pub const EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_REGISTER_V1: &'static str =
        "ak.edge.push.device_registration.command.register.v1";
    pub const EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_UNREGISTER_V1: &'static str =
        "ak.edge.push.device_registration.command.unregister.v1";
    pub const EDGE_PUSH_REGISTRATION_COMMAND_APPLY_V1: &'static str =
        "ak.edge.push.registration.command.apply.v1";
    pub const FIND_DIRECTORY_READ_DESCRIBE_V1: &'static str = "ak.find.directory.read.describe.v1";
    pub const FIND_DIRECTORY_REALM_READ_RESOLVE_V1: &'static str =
        "ak.find.directory.realm.read.resolve.v1";
    pub const FIND_DIRECTORY_REALM_READ_SEARCH_V1: &'static str =
        "ak.find.directory.realm.read.search.v1";
    pub const GATE_ACCOUNT_AUTHENTICATION_HANDOFF_EXCHANGE_CREATE_V1: &'static str =
        "ak.gate.account.authentication_handoff.exchange.create.v1";
    pub const GATE_ACCOUNT_COMMAND_LOGOUT_V1: &'static str = "ak.gate.account.command.logout.v1";
    pub const GATE_ACCOUNT_COMMAND_REGISTER_V1: &'static str =
        "ak.gate.account.command.register.v1";
    pub const GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_APPROVE_V1: &'static str =
        "ak.gate.account.device_pairing.command.approve.v1";
    pub const GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CLAIM_CODE_V1: &'static str =
        "ak.gate.account.device_pairing.command.claim_code.v1";
    pub const GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CREATE_V1: &'static str =
        "ak.gate.account.device_pairing.command.create.v1";
    pub const GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_CREATE_V1: &'static str =
        "ak.gate.account.erasure_request.command.create.v1";
    pub const GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_RECOVER_V1: &'static str =
        "ak.gate.account.erasure_request.command.recover.v1";
    pub const GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1: &'static str =
        "ak.gate.account.erasure_request.resource.get.v1";
    pub const GATE_ACCOUNT_IDENTITY_CREATION_COMMAND_ABANDON_V1: &'static str =
        "ak.gate.account.identity_creation.command.abandon.v1";
    pub const GATE_ACCOUNT_READ_ONBOARDING_V1: &'static str = "ak.gate.account.read.onboarding.v1";
    pub const GATE_ACCOUNT_RECOVERY_COMPLETION_GRANT_COMMAND_ISSUE_V1: &'static str =
        "ak.gate.account.recovery_completion_grant.command.issue.v1";
    pub const GATE_ACCOUNT_RECOVERY_POLICY_APPROVAL_COMMAND_ISSUE_V1: &'static str =
        "ak.gate.account.recovery_policy_approval.command.issue.v1";
    pub const GATE_ACCOUNT_SECURITY_ROTATION_APPROVAL_COMMAND_ISSUE_V1: &'static str =
        "ak.gate.account.security_rotation_approval.command.issue.v1";
    pub const GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1: &'static str =
        "ak.gate.account.session_grant.command.issue.v1";
    pub const GATE_ACCOUNT_SESSION_GRANT_COMMAND_REFRESH_V1: &'static str =
        "ak.gate.account.session_grant.command.refresh.v1";
    pub const GATE_ACCOUNT_SESSION_GRANT_COMMAND_REVOKE_V1: &'static str =
        "ak.gate.account.session_grant.command.revoke.v1";
    pub const GATE_STATION_ENDPOINT_RECONFIRMATION_COMMAND_EXCHANGE_V1: &'static str =
        "ak.gate.station.endpoint_reconfirmation.command.exchange.v1";
    pub const OPEN_DEVICE_PAIRING_READ_RESOLVE_V1: &'static str =
        "ak.open.device_pairing.read.resolve.v1";
    pub const OPEN_DEVICE_PAIRING_READ_STATUS_V1: &'static str =
        "ak.open.device_pairing.read.status.v1";
    pub const OPEN_INVITE_LOCATOR_READ_RESOLVE_V1: &'static str =
        "ak.open.invite_locator.read.resolve.v1";
    pub const OPEN_MIMI_IDENTIFIER_READ_LOOKUP_V1: &'static str =
        "ak.open.mimi.identifier.read.lookup.v1";
    pub const OPEN_MIMI_PROVIDER_DIRECTORY_RESOURCE_GET_V1: &'static str =
        "ak.open.mimi.provider_directory.resource.get.v1";
    pub const OPEN_PRINCIPAL_RESOLUTION_RESOURCE_GET_V1: &'static str =
        "ak.open.principal.resolution.resource.get.v1";
    pub const OPEN_REALM_AUTHORITY_BUNDLE_READ_RESOLVE_V1: &'static str =
        "ak.open.realm_authority_bundle.read.resolve.v1";
    pub const OPEN_SERVICE_RESOLUTION_RESOURCE_GET_V1: &'static str =
        "ak.open.service.resolution.resource.get.v1";
    pub const PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1: &'static str =
        "ak.peer.account_status.command.submit.v1";
    pub const PEER_ACCOUNT_STATUS_READ_RESOLVE_V1: &'static str =
        "ak.peer.account_status.read.resolve.v1";
    pub const PEER_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1: &'static str =
        "ak.peer.agent.action_request.command.settle.v1";
    pub const PEER_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1: &'static str =
        "ak.peer.applet.configuration.command.submit.v1";
    pub const PEER_CALL_INVITATION_COMMAND_RELAY_V1: &'static str =
        "ak.peer.call.invitation.command.relay.v1";
    pub const PEER_CALL_INVITATION_ADMISSION_READ_RESOLVE_V1: &'static str =
        "ak.peer.call.invitation_admission.read.resolve.v1";
    pub const PEER_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1: &'static str =
        "ak.peer.call.media_token.exchange.issue.v1";
    pub const PEER_COMMITTED_EVENT_READ_SCAN_V1: &'static str =
        "ak.peer.committed_event.read.scan.v1";
    pub const PEER_CONSENT_COMMAND_PROXY_V1: &'static str = "ak.peer.consent.command.proxy.v1";
    pub const PEER_CONSENT_COMMAND_REQUEST_V1: &'static str = "ak.peer.consent.command.request.v1";
    pub const PEER_CONSENT_EFFECT_COMMAND_PUBLISH_V1: &'static str =
        "ak.peer.consent.effect.command.publish.v1";
    pub const PEER_CONSENT_READ_CURRENT_V1: &'static str = "ak.peer.consent.read.current.v1";
    pub const PEER_CONTACT_COMMAND_SUBMIT_V1: &'static str = "ak.peer.contact.command.submit.v1";
    pub const PEER_CURRENT_STATE_READ_EXACT_V1: &'static str =
        "ak.peer.current_state.read.exact.v1";
    pub const PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1: &'static str =
        "ak.peer.erasure_receipt.command.submit.v1";
    pub const PEER_ERASURE_RECEIPT_RESOURCE_GET_V1: &'static str =
        "ak.peer.erasure_receipt.resource.get.v1";
    pub const PEER_EVENTS_COMMAND_SUBMIT_V1: &'static str = "ak.peer.events.command.submit.v1";
    pub const PEER_INVITES_COMMAND_SUBMIT_V1: &'static str = "ak.peer.invites.command.submit.v1";
    pub const PEER_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1: &'static str =
        "ak.peer.keys.keypackage_claim.read.resolve.v1";
    pub const PEER_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1: &'static str =
        "ak.peer.keys.keypackages.command.claim.v1";
    pub const PEER_KEYS_READ_LOOKUP_V1: &'static str = "ak.peer.keys.read.lookup.v1";
    pub const PEER_MIMI_CONSENT_COMMAND_REQUEST_V1: &'static str =
        "ak.peer.mimi.consent.command.request.v1";
    pub const PEER_MIMI_CONSENT_COMMAND_UPDATE_V1: &'static str =
        "ak.peer.mimi.consent.command.update.v1";
    pub const PEER_MIMI_KEY_MATERIAL_EXCHANGE_REQUEST_V1: &'static str =
        "ak.peer.mimi.key_material.exchange.request.v1";
    pub const PEER_MIMI_MEDIA_COMMAND_PROXY_DOWNLOAD_V1: &'static str =
        "ak.peer.mimi.media.command.proxy_download.v1";
    pub const PEER_MIMI_MESSAGE_COMMAND_SUBMIT_V1: &'static str =
        "ak.peer.mimi.message.command.submit.v1";
    pub const PEER_MIMI_STRAND_COMMAND_NOTIFY_V1: &'static str =
        "ak.peer.mimi.strand.command.notify.v1";
    pub const PEER_MIMI_STRAND_COMMAND_UPDATE_V1: &'static str =
        "ak.peer.mimi.strand.command.update.v1";
    pub const PEER_MLS_CLAIM_FINALITY_READ_RESOLVE_V1: &'static str =
        "ak.peer.mls.claim_finality.read.resolve.v1";
    pub const PEER_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1: &'static str =
        "ak.peer.mls.group_state_material.read.resolve.v1";
    pub const PEER_MLS_JOIN_FINALITY_READ_RESOLVE_V1: &'static str =
        "ak.peer.mls.join_finality.read.resolve.v1";
    pub const PEER_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1: &'static str =
        "ak.peer.mls.recovery_scope.command.reconcile.v1";
    pub const PEER_MLS_REMOVAL_TARGET_READ_RESOLVE_V1: &'static str =
        "ak.peer.mls.removal_target.read.resolve.v1";
    pub const PEER_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1: &'static str =
        "ak.peer.mls.roster_authority.read.resolve.v1";
    pub const PEER_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1: &'static str =
        "ak.peer.realm_actor.material.read.resolve.v1";
    pub const PEER_REALM_AUTHORITY_COMMAND_HANDOFF_V1: &'static str =
        "ak.peer.realm_authority.command.handoff.v1";
    pub const PEER_REALM_JOIN_READ_BOOTSTRAP_V1: &'static str =
        "ak.peer.realm_join.read.bootstrap.v1";
    pub const PEER_REALM_JOIN_READ_PREVIEW_V1: &'static str = "ak.peer.realm_join.read.preview.v1";
    pub const PEER_SIGNAL_COMMAND_RELAY_V1: &'static str = "ak.peer.signal.command.relay.v1";
    pub const ROOT_IDENTITY_DID_OPERATION_COMMAND_SUBMIT_V1: &'static str =
        "ak.root.identity.did_operation.command.submit.v1";
    pub const ROOT_IDENTITY_DOCUMENT_READ_RESOLVE_V1: &'static str =
        "ak.root.identity.document.read.resolve.v1";
    pub const ROOT_IDENTITY_LOG_READ_LIST_V1: &'static str = "ak.root.identity.log.read.list.v1";
    pub const ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_ENSURE_V1: &'static str =
        "ak.root.identity.organization_registration.command.ensure.v1";
    pub const ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_PREPARE_V1: &'static str =
        "ak.root.identity.organization_registration.command.prepare.v1";
    pub const ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_REVOKE_V1: &'static str =
        "ak.root.identity.organization_registration.command.revoke.v1";
    pub const ROOT_IDENTITY_ORGANIZATION_REGISTRATION_RESOURCE_GET_V1: &'static str =
        "ak.root.identity.organization_registration.resource.get.v1";
    pub const ROOT_IDENTITY_READ_DESCRIBE_V1: &'static str = "ak.root.identity.read.describe.v1";
    pub const ROOT_IDENTITY_READ_RESOLVE_V1: &'static str = "ak.root.identity.read.resolve.v1";
    pub const ROOT_IDENTITY_RECEIPT_READ_LIST_V1: &'static str =
        "ak.root.identity.receipt.read.list.v1";
    pub const ROOT_IDENTITY_SERVICE_REGISTRATION_COMMAND_ENSURE_V1: &'static str =
        "ak.root.identity.service_registration.command.ensure.v1";
    pub const ROOT_IDENTITY_SERVICE_REGISTRATION_READ_RESOLVE_V1: &'static str =
        "ak.root.identity.service_registration.read.resolve.v1";
    pub const SELF_ACCOUNT_CURRENT_PRINCIPAL_RESOURCE_GET_V1: &'static str =
        "ak.self.account.current_principal.resource.get.v1";
    pub const SELF_ACCOUNT_READ_VIEWER_V1: &'static str = "ak.self.account.read.viewer.v1";
    pub const SELF_ACCOUNT_STREAM_SUBSCRIBE_V1: &'static str =
        "ak.self.account.stream.subscribe.v1";
    pub const SELF_ACCOUNT_DATA_ENTRY_COMMAND_DISMISS_V1: &'static str =
        "ak.self.account_data.entry.command.dismiss.v1";
    pub const SELF_ACCOUNT_DATA_READ_LIST_V1: &'static str = "ak.self.account_data.read.list.v1";
    pub const SELF_ACCOUNT_DATA_RESOURCE_GET_V1: &'static str =
        "ak.self.account_data.resource.get.v1";
    pub const SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1: &'static str =
        "ak.self.actor_private_events.command.submit.v1";
    pub const SELF_ACTOR_PROFILE_READ_RESOLVE_V1: &'static str =
        "ak.self.actor_profile.read.resolve.v1";
    pub const SELF_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1: &'static str =
        "ak.self.agent.action_request.command.settle.v1";
    pub const SELF_AGENT_ACTION_REQUEST_READ_LIST_V1: &'static str =
        "ak.self.agent.action_request.read.list.v1";
    pub const SELF_AGENT_COMMAND_PROVISION_V1: &'static str = "ak.self.agent.command.provision.v1";
    pub const SELF_AGENT_PARTICIPATION_RESOURCE_GET_V1: &'static str =
        "ak.self.agent.participation.resource.get.v1";
    pub const SELF_AGENT_READ_LIST_V1: &'static str = "ak.self.agent.read.list.v1";
    pub const SELF_AGENT_RESOURCE_GET_V1: &'static str = "ak.self.agent.resource.get.v1";
    pub const SELF_APPLET_COMMAND_INSTALL_V1: &'static str = "ak.self.applet.command.install.v1";
    pub const SELF_APPLET_COMMAND_REVOKE_V1: &'static str = "ak.self.applet.command.revoke.v1";
    pub const SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1: &'static str =
        "ak.self.applet.configuration.command.submit.v1";
    pub const SELF_APPLET_INSTALL_READ_PREVIEW_V1: &'static str =
        "ak.self.applet.install.read.preview.v1";
    pub const SELF_APPLET_REVOKE_READ_PREVIEW_V1: &'static str =
        "ak.self.applet.revoke.read.preview.v1";
    pub const SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1: &'static str =
        "ak.self.authz.effective_grant.read.resolve.v1";
    pub const SELF_BLOB_COMMAND_PRESIGN_V1: &'static str = "ak.self.blob.command.presign.v1";
    pub const SELF_BLOB_COMMAND_UPLOAD_V1: &'static str = "ak.self.blob.command.upload.v1";
    pub const SELF_BLOB_RESOURCE_GET_V1: &'static str = "ak.self.blob.resource.get.v1";
    pub const SELF_BLOB_RESOURCE_HEAD_V1: &'static str = "ak.self.blob.resource.head.v1";
    pub const SELF_CALL_ICE_CONFIGURATION_READ_RESOLVE_V1: &'static str =
        "ak.self.call.ice_configuration.read.resolve.v1";
    pub const SELF_CALL_INVITATION_COMMAND_SEND_V1: &'static str =
        "ak.self.call.invitation.command.send.v1";
    pub const SELF_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1: &'static str =
        "ak.self.call.media_token.exchange.issue.v1";
    pub const SELF_COMMITTED_EVENT_DELIVERY_STATUS_RESOURCE_GET_V1: &'static str =
        "ak.self.committed_event.delivery_status.resource.get.v1";
    pub const SELF_COMMITTED_EVENT_READ_SCAN_V1: &'static str =
        "ak.self.committed_event.read.scan.v1";
    pub const SELF_COMMITTED_EVENT_RESOURCE_GET_V1: &'static str =
        "ak.self.committed_event.resource.get.v1";
    pub const SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1: &'static str =
        "ak.self.committed_event.stream.subscribe.v1";
    pub const SELF_CONSENT_COMMAND_REQUEST_V1: &'static str = "ak.self.consent.command.request.v1";
    pub const SELF_CONSENT_READ_CURRENT_V1: &'static str = "ak.self.consent.read.current.v1";
    pub const SELF_CONSENT_READ_LIST_V1: &'static str = "ak.self.consent.read.list.v1";
    pub const SELF_CONTACT_COMMAND_REJECT_V1: &'static str = "ak.self.contact.command.reject.v1";
    pub const SELF_CONTACT_COMMAND_REQUEST_V1: &'static str = "ak.self.contact.command.request.v1";
    pub const SELF_CONTACT_COMMAND_RESPOND_V1: &'static str = "ak.self.contact.command.respond.v1";
    pub const SELF_CONTACT_COMMAND_TOMBSTONE_V1: &'static str =
        "ak.self.contact.command.tombstone.v1";
    pub const SELF_CONTACT_PRESTATE_READ_RESOLVE_V1: &'static str =
        "ak.self.contact.prestate.read.resolve.v1";
    pub const SELF_CONTACT_READ_LIST_V1: &'static str = "ak.self.contact.read.list.v1";
    pub const SELF_CONTACT_SCOPE_COMMAND_UPDATE_V1: &'static str =
        "ak.self.contact.scope.command.update.v1";
    pub const SELF_CURRENT_STATE_READ_EXACT_V1: &'static str =
        "ak.self.current_state.read.exact.v1";
    pub const SELF_DEVICE_MESSAGES_COMMAND_ACK_V1: &'static str =
        "ak.self.device_messages.command.ack.v1";
    pub const SELF_DEVICE_MESSAGES_COMMAND_SEND_V1: &'static str =
        "ak.self.device_messages.command.send.v1";
    pub const SELF_DEVICE_MESSAGES_READ_LIST_V1: &'static str =
        "ak.self.device_messages.read.list.v1";
    pub const SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1: &'static str =
        "ak.self.direct_conversation.read.resolve.v1";
    pub const SELF_ENDPOINT_RECONFIRMATION_COMMAND_REGISTER_V1: &'static str =
        "ak.self.endpoint_reconfirmation.command.register.v1";
    pub const SELF_EVENTS_COMMAND_SUBMIT_V1: &'static str = "ak.self.events.command.submit.v1";
    pub const SELF_IDENTITY_RESOLUTION_AUDIT_READ_LIST_V1: &'static str =
        "ak.self.identity.resolution_audit.read.list.v1";
    pub const SELF_INVITE_LOCATOR_COMMAND_ISSUE_V1: &'static str =
        "ak.self.invite_locator.command.issue.v1";
    pub const SELF_INVITE_LOCATOR_COMMAND_REVOKE_V1: &'static str =
        "ak.self.invite_locator.command.revoke.v1";
    pub const SELF_INVITE_LOCATOR_READ_LIST_V1: &'static str =
        "ak.self.invite_locator.read.list.v1";
    pub const SELF_INVITE_RECEIVE_POLICY_RESOURCE_GET_V1: &'static str =
        "ak.self.invite_receive_policy.resource.get.v1";
    pub const SELF_INVITE_RECEIVE_POLICY_RESOURCE_REPLACE_V1: &'static str =
        "ak.self.invite_receive_policy.resource.replace.v1";
    pub const SELF_INVITES_COMMAND_DISPATCH_V1: &'static str =
        "ak.self.invites.command.dispatch.v1";
    pub const SELF_KEYS_BACKUP_COMMAND_ERASE_V1: &'static str =
        "ak.self.keys.backup.command.erase.v1";
    pub const SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1: &'static str =
        "ak.self.keys.backup.command.unlock.v1";
    pub const SELF_KEYS_BACKUP_DELETE_CHALLENGE_COMMAND_ISSUE_V1: &'static str =
        "ak.self.keys.backup.delete_challenge.command.issue.v1";
    pub const SELF_KEYS_BACKUP_READ_LIST_V1: &'static str = "ak.self.keys.backup.read.list.v1";
    pub const SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1: &'static str =
        "ak.self.keys.backup.resource.replace.v1";
    pub const SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1: &'static str =
        "ak.self.keys.backup.unlock_challenge.command.issue.v1";
    pub const SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1: &'static str =
        "ak.self.keys.keypackage_claim.read.resolve.v1";
    pub const SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1: &'static str =
        "ak.self.keys.keypackage_disposal.read.resolve.v1";
    pub const SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1: &'static str =
        "ak.self.keys.keypackages.command.claim.v1";
    pub const SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1: &'static str =
        "ak.self.keys.keypackages.command.consume.v1";
    pub const SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1: &'static str =
        "ak.self.keys.keypackages.command.revoke.v1";
    pub const SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1: &'static str =
        "ak.self.keys.keypackages.command.upload.v1";
    pub const SELF_KEYS_READ_LOOKUP_V1: &'static str = "ak.self.keys.read.lookup.v1";
    pub const SELF_MEDIA_SERVICE_BINDING_READ_RESOLVE_V1: &'static str =
        "ak.self.media_service_binding.read.resolve.v1";
    pub const SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1: &'static str =
        "ak.self.mls.content_recovery.resource.get.v1";
    pub const SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1: &'static str =
        "ak.self.mls.group_state_material.read.resolve.v1";
    pub const SELF_MLS_JOIN_RECEIPT_COMMAND_ISSUE_V1: &'static str =
        "ak.self.mls.join_receipt.command.issue.v1";
    pub const SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1: &'static str =
        "ak.self.mls.recovery_scope.command.reconcile.v1";
    pub const SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1: &'static str =
        "ak.self.mls.removal_target.read.resolve.v1";
    pub const SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1: &'static str =
        "ak.self.mls.roster_authority.read.resolve.v1";
    pub const SELF_READ_CURSOR_READ_LIST_V1: &'static str = "ak.self.read_cursor.read.list.v1";
    pub const SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1: &'static str =
        "ak.self.realm_actor.material.read.resolve.v1";
    pub const SELF_REALM_JOIN_COMMAND_PREPARE_V1: &'static str =
        "ak.self.realm_join.command.prepare.v1";
    pub const SELF_REALM_JOIN_READ_PREVIEW_V1: &'static str = "ak.self.realm_join.read.preview.v1";
    pub const SELF_REALM_LINK_READ_LIST_V1: &'static str = "ak.self.realm_link.read.list.v1";
    pub const SELF_REALM_ORGANIZATION_READ_LIST_V1: &'static str =
        "ak.self.realm_organization.read.list.v1";
    pub const SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1: &'static str =
        "ak.self.realm_state_snapshot.head.read.resolve.v1";
    pub const SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1: &'static str =
        "ak.self.realm_state_snapshot.resource.get.v1";
    pub const SELF_REALM_STREAM_READ_LIST_V1: &'static str = "ak.self.realm_stream.read.list.v1";
    pub const SELF_RECOVERY_POLICY_RESOURCE_GET_V1: &'static str =
        "ak.self.recovery_policy.resource.get.v1";
    pub const SELF_RECOVERY_SESSION_COMMAND_CREATE_V1: &'static str =
        "ak.self.recovery_session.command.create.v1";
    pub const SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1: &'static str =
        "ak.self.recovery_session.proof.command.submit.v1";
    pub const SELF_RECOVERY_SESSION_RESOURCE_GET_V1: &'static str =
        "ak.self.recovery_session.resource.get.v1";
    pub const SELF_SECURITY_TRANSACTION_COMMAND_CONTINUE_V1: &'static str =
        "ak.self.security_transaction.command.continue.v1";
    pub const SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1: &'static str =
        "ak.self.security_transaction.command.create.v1";
    pub const SELF_SECURITY_TRANSACTION_RESOURCE_GET_V1: &'static str =
        "ak.self.security_transaction.resource.get.v1";
    pub const SELF_SIDECAR_COMMAND_ENSURE_V1: &'static str = "ak.self.sidecar.command.ensure.v1";
    pub const SELF_SIDECAR_READ_LIST_V1: &'static str = "ak.self.sidecar.read.list.v1";
    pub const SELF_SIDECAR_RESOURCE_GET_V1: &'static str = "ak.self.sidecar.resource.get.v1";
    pub const SELF_SIGNAL_COMMAND_SEND_V1: &'static str = "ak.self.signal.command.send.v1";
    pub const SELF_SIGNAL_STREAM_SUBSCRIBE_V1: &'static str = "ak.self.signal.stream.subscribe.v1";
    pub const SELF_SIGNER_KEYS_READ_RESOLVE_V1: &'static str =
        "ak.self.signer_keys.read.resolve.v1";
    pub const SELF_SPACE_READ_LIST_V1: &'static str = "ak.self.space.read.list.v1";
    pub const SELF_STRAND_READ_LIST_V1: &'static str = "ak.self.strand.read.list.v1";
    pub const SERVER_READ_DESCRIBE_V1: &'static str = "ak.server.read.describe.v1";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdgeAppletActorReadResolveV1 => Self::EDGE_APPLET_ACTOR_READ_RESOLVE_V1,
            Self::EdgeAppletAuthorityMaterialReadResolveV1 => {
                Self::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1
            }
            Self::EdgeAppletConfigurationCommandExecuteV1 => {
                Self::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1
            }
            Self::EdgeAppletGhostReadResolveV1 => Self::EDGE_APPLET_GHOST_READ_RESOLVE_V1,
            Self::EdgeAppletProtocolResourceGetV1 => Self::EDGE_APPLET_PROTOCOL_RESOURCE_GET_V1,
            Self::EdgeAppletReadDescribeV1 => Self::EDGE_APPLET_READ_DESCRIBE_V1,
            Self::EdgeAppletReadPingV1 => Self::EDGE_APPLET_READ_PING_V1,
            Self::EdgeAppletRealmReadResolveV1 => Self::EDGE_APPLET_REALM_READ_RESOLVE_V1,
            Self::EdgeAppletThirdPartyLocationReadResolveV1 => {
                Self::EDGE_APPLET_THIRD_PARTY_LOCATION_READ_RESOLVE_V1
            }
            Self::EdgeAppletTransactionCommandSubmitV1 => {
                Self::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1
            }
            Self::EdgeCaptureBlobCommandUploadV1 => Self::EDGE_CAPTURE_BLOB_COMMAND_UPLOAD_V1,
            Self::EdgePushCommandNotifyV1 => Self::EDGE_PUSH_COMMAND_NOTIFY_V1,
            Self::EdgePushDeviceRegistrationCommandRegisterV1 => {
                Self::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_REGISTER_V1
            }
            Self::EdgePushDeviceRegistrationCommandUnregisterV1 => {
                Self::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_UNREGISTER_V1
            }
            Self::EdgePushRegistrationCommandApplyV1 => {
                Self::EDGE_PUSH_REGISTRATION_COMMAND_APPLY_V1
            }
            Self::FindDirectoryReadDescribeV1 => Self::FIND_DIRECTORY_READ_DESCRIBE_V1,
            Self::FindDirectoryRealmReadResolveV1 => Self::FIND_DIRECTORY_REALM_READ_RESOLVE_V1,
            Self::FindDirectoryRealmReadSearchV1 => Self::FIND_DIRECTORY_REALM_READ_SEARCH_V1,
            Self::GateAccountAuthenticationHandoffExchangeCreateV1 => {
                Self::GATE_ACCOUNT_AUTHENTICATION_HANDOFF_EXCHANGE_CREATE_V1
            }
            Self::GateAccountCommandLogoutV1 => Self::GATE_ACCOUNT_COMMAND_LOGOUT_V1,
            Self::GateAccountCommandRegisterV1 => Self::GATE_ACCOUNT_COMMAND_REGISTER_V1,
            Self::GateAccountDevicePairingCommandApproveV1 => {
                Self::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_APPROVE_V1
            }
            Self::GateAccountDevicePairingCommandClaimCodeV1 => {
                Self::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CLAIM_CODE_V1
            }
            Self::GateAccountDevicePairingCommandCreateV1 => {
                Self::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CREATE_V1
            }
            Self::GateAccountErasureRequestCommandCreateV1 => {
                Self::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_CREATE_V1
            }
            Self::GateAccountErasureRequestCommandRecoverV1 => {
                Self::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_RECOVER_V1
            }
            Self::GateAccountErasureRequestResourceGetV1 => {
                Self::GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1
            }
            Self::GateAccountIdentityCreationCommandAbandonV1 => {
                Self::GATE_ACCOUNT_IDENTITY_CREATION_COMMAND_ABANDON_V1
            }
            Self::GateAccountReadOnboardingV1 => Self::GATE_ACCOUNT_READ_ONBOARDING_V1,
            Self::GateAccountRecoveryCompletionGrantCommandIssueV1 => {
                Self::GATE_ACCOUNT_RECOVERY_COMPLETION_GRANT_COMMAND_ISSUE_V1
            }
            Self::GateAccountRecoveryPolicyApprovalCommandIssueV1 => {
                Self::GATE_ACCOUNT_RECOVERY_POLICY_APPROVAL_COMMAND_ISSUE_V1
            }
            Self::GateAccountSecurityRotationApprovalCommandIssueV1 => {
                Self::GATE_ACCOUNT_SECURITY_ROTATION_APPROVAL_COMMAND_ISSUE_V1
            }
            Self::GateAccountSessionGrantCommandIssueV1 => {
                Self::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1
            }
            Self::GateAccountSessionGrantCommandRefreshV1 => {
                Self::GATE_ACCOUNT_SESSION_GRANT_COMMAND_REFRESH_V1
            }
            Self::GateAccountSessionGrantCommandRevokeV1 => {
                Self::GATE_ACCOUNT_SESSION_GRANT_COMMAND_REVOKE_V1
            }
            Self::GateStationEndpointReconfirmationCommandExchangeV1 => {
                Self::GATE_STATION_ENDPOINT_RECONFIRMATION_COMMAND_EXCHANGE_V1
            }
            Self::OpenDevicePairingReadResolveV1 => Self::OPEN_DEVICE_PAIRING_READ_RESOLVE_V1,
            Self::OpenDevicePairingReadStatusV1 => Self::OPEN_DEVICE_PAIRING_READ_STATUS_V1,
            Self::OpenInviteLocatorReadResolveV1 => Self::OPEN_INVITE_LOCATOR_READ_RESOLVE_V1,
            Self::OpenMimiIdentifierReadLookupV1 => Self::OPEN_MIMI_IDENTIFIER_READ_LOOKUP_V1,
            Self::OpenMimiProviderDirectoryResourceGetV1 => {
                Self::OPEN_MIMI_PROVIDER_DIRECTORY_RESOURCE_GET_V1
            }
            Self::OpenPrincipalResolutionResourceGetV1 => {
                Self::OPEN_PRINCIPAL_RESOLUTION_RESOURCE_GET_V1
            }
            Self::OpenRealmAuthorityBundleReadResolveV1 => {
                Self::OPEN_REALM_AUTHORITY_BUNDLE_READ_RESOLVE_V1
            }
            Self::OpenServiceResolutionResourceGetV1 => {
                Self::OPEN_SERVICE_RESOLUTION_RESOURCE_GET_V1
            }
            Self::PeerAccountStatusCommandSubmitV1 => Self::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1,
            Self::PeerAccountStatusReadResolveV1 => Self::PEER_ACCOUNT_STATUS_READ_RESOLVE_V1,
            Self::PeerAgentActionRequestCommandSettleV1 => {
                Self::PEER_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1
            }
            Self::PeerAppletConfigurationCommandSubmitV1 => {
                Self::PEER_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1
            }
            Self::PeerCallInvitationCommandRelayV1 => Self::PEER_CALL_INVITATION_COMMAND_RELAY_V1,
            Self::PeerCallInvitationAdmissionReadResolveV1 => {
                Self::PEER_CALL_INVITATION_ADMISSION_READ_RESOLVE_V1
            }
            Self::PeerCallMediaTokenExchangeIssueV1 => {
                Self::PEER_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1
            }
            Self::PeerCommittedEventReadScanV1 => Self::PEER_COMMITTED_EVENT_READ_SCAN_V1,
            Self::PeerConsentCommandProxyV1 => Self::PEER_CONSENT_COMMAND_PROXY_V1,
            Self::PeerConsentCommandRequestV1 => Self::PEER_CONSENT_COMMAND_REQUEST_V1,
            Self::PeerConsentEffectCommandPublishV1 => Self::PEER_CONSENT_EFFECT_COMMAND_PUBLISH_V1,
            Self::PeerConsentReadCurrentV1 => Self::PEER_CONSENT_READ_CURRENT_V1,
            Self::PeerContactCommandSubmitV1 => Self::PEER_CONTACT_COMMAND_SUBMIT_V1,
            Self::PeerCurrentStateReadExactV1 => Self::PEER_CURRENT_STATE_READ_EXACT_V1,
            Self::PeerErasureReceiptCommandSubmitV1 => Self::PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1,
            Self::PeerErasureReceiptResourceGetV1 => Self::PEER_ERASURE_RECEIPT_RESOURCE_GET_V1,
            Self::PeerEventsCommandSubmitV1 => Self::PEER_EVENTS_COMMAND_SUBMIT_V1,
            Self::PeerInvitesCommandSubmitV1 => Self::PEER_INVITES_COMMAND_SUBMIT_V1,
            Self::PeerKeysKeypackageClaimReadResolveV1 => {
                Self::PEER_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1
            }
            Self::PeerKeysKeypackagesCommandClaimV1 => Self::PEER_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
            Self::PeerKeysReadLookupV1 => Self::PEER_KEYS_READ_LOOKUP_V1,
            Self::PeerMimiConsentCommandRequestV1 => Self::PEER_MIMI_CONSENT_COMMAND_REQUEST_V1,
            Self::PeerMimiConsentCommandUpdateV1 => Self::PEER_MIMI_CONSENT_COMMAND_UPDATE_V1,
            Self::PeerMimiKeyMaterialExchangeRequestV1 => {
                Self::PEER_MIMI_KEY_MATERIAL_EXCHANGE_REQUEST_V1
            }
            Self::PeerMimiMediaCommandProxyDownloadV1 => {
                Self::PEER_MIMI_MEDIA_COMMAND_PROXY_DOWNLOAD_V1
            }
            Self::PeerMimiMessageCommandSubmitV1 => Self::PEER_MIMI_MESSAGE_COMMAND_SUBMIT_V1,
            Self::PeerMimiStrandCommandNotifyV1 => Self::PEER_MIMI_STRAND_COMMAND_NOTIFY_V1,
            Self::PeerMimiStrandCommandUpdateV1 => Self::PEER_MIMI_STRAND_COMMAND_UPDATE_V1,
            Self::PeerMlsClaimFinalityReadResolveV1 => {
                Self::PEER_MLS_CLAIM_FINALITY_READ_RESOLVE_V1
            }
            Self::PeerMlsGroupStateMaterialReadResolveV1 => {
                Self::PEER_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1
            }
            Self::PeerMlsJoinFinalityReadResolveV1 => Self::PEER_MLS_JOIN_FINALITY_READ_RESOLVE_V1,
            Self::PeerMlsRecoveryScopeCommandReconcileV1 => {
                Self::PEER_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1
            }
            Self::PeerMlsRemovalTargetReadResolveV1 => {
                Self::PEER_MLS_REMOVAL_TARGET_READ_RESOLVE_V1
            }
            Self::PeerMlsRosterAuthorityReadResolveV1 => {
                Self::PEER_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1
            }
            Self::PeerRealmActorMaterialReadResolveV1 => {
                Self::PEER_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1
            }
            Self::PeerRealmAuthorityCommandHandoffV1 => {
                Self::PEER_REALM_AUTHORITY_COMMAND_HANDOFF_V1
            }
            Self::PeerRealmJoinReadBootstrapV1 => Self::PEER_REALM_JOIN_READ_BOOTSTRAP_V1,
            Self::PeerRealmJoinReadPreviewV1 => Self::PEER_REALM_JOIN_READ_PREVIEW_V1,
            Self::PeerSignalCommandRelayV1 => Self::PEER_SIGNAL_COMMAND_RELAY_V1,
            Self::RootIdentityDidOperationCommandSubmitV1 => {
                Self::ROOT_IDENTITY_DID_OPERATION_COMMAND_SUBMIT_V1
            }
            Self::RootIdentityDocumentReadResolveV1 => Self::ROOT_IDENTITY_DOCUMENT_READ_RESOLVE_V1,
            Self::RootIdentityLogReadListV1 => Self::ROOT_IDENTITY_LOG_READ_LIST_V1,
            Self::RootIdentityOrganizationRegistrationCommandEnsureV1 => {
                Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_ENSURE_V1
            }
            Self::RootIdentityOrganizationRegistrationCommandPrepareV1 => {
                Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_PREPARE_V1
            }
            Self::RootIdentityOrganizationRegistrationCommandRevokeV1 => {
                Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_REVOKE_V1
            }
            Self::RootIdentityOrganizationRegistrationResourceGetV1 => {
                Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_RESOURCE_GET_V1
            }
            Self::RootIdentityReadDescribeV1 => Self::ROOT_IDENTITY_READ_DESCRIBE_V1,
            Self::RootIdentityReadResolveV1 => Self::ROOT_IDENTITY_READ_RESOLVE_V1,
            Self::RootIdentityReceiptReadListV1 => Self::ROOT_IDENTITY_RECEIPT_READ_LIST_V1,
            Self::RootIdentityServiceRegistrationCommandEnsureV1 => {
                Self::ROOT_IDENTITY_SERVICE_REGISTRATION_COMMAND_ENSURE_V1
            }
            Self::RootIdentityServiceRegistrationReadResolveV1 => {
                Self::ROOT_IDENTITY_SERVICE_REGISTRATION_READ_RESOLVE_V1
            }
            Self::SelfAccountCurrentPrincipalResourceGetV1 => {
                Self::SELF_ACCOUNT_CURRENT_PRINCIPAL_RESOURCE_GET_V1
            }
            Self::SelfAccountReadViewerV1 => Self::SELF_ACCOUNT_READ_VIEWER_V1,
            Self::SelfAccountStreamSubscribeV1 => Self::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
            Self::SelfAccountDataEntryCommandDismissV1 => {
                Self::SELF_ACCOUNT_DATA_ENTRY_COMMAND_DISMISS_V1
            }
            Self::SelfAccountDataReadListV1 => Self::SELF_ACCOUNT_DATA_READ_LIST_V1,
            Self::SelfAccountDataResourceGetV1 => Self::SELF_ACCOUNT_DATA_RESOURCE_GET_V1,
            Self::SelfActorPrivateEventsCommandSubmitV1 => {
                Self::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1
            }
            Self::SelfActorProfileReadResolveV1 => Self::SELF_ACTOR_PROFILE_READ_RESOLVE_V1,
            Self::SelfAgentActionRequestCommandSettleV1 => {
                Self::SELF_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1
            }
            Self::SelfAgentActionRequestReadListV1 => Self::SELF_AGENT_ACTION_REQUEST_READ_LIST_V1,
            Self::SelfAgentCommandProvisionV1 => Self::SELF_AGENT_COMMAND_PROVISION_V1,
            Self::SelfAgentParticipationResourceGetV1 => {
                Self::SELF_AGENT_PARTICIPATION_RESOURCE_GET_V1
            }
            Self::SelfAgentReadListV1 => Self::SELF_AGENT_READ_LIST_V1,
            Self::SelfAgentResourceGetV1 => Self::SELF_AGENT_RESOURCE_GET_V1,
            Self::SelfAppletCommandInstallV1 => Self::SELF_APPLET_COMMAND_INSTALL_V1,
            Self::SelfAppletCommandRevokeV1 => Self::SELF_APPLET_COMMAND_REVOKE_V1,
            Self::SelfAppletConfigurationCommandSubmitV1 => {
                Self::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1
            }
            Self::SelfAppletInstallReadPreviewV1 => Self::SELF_APPLET_INSTALL_READ_PREVIEW_V1,
            Self::SelfAppletRevokeReadPreviewV1 => Self::SELF_APPLET_REVOKE_READ_PREVIEW_V1,
            Self::SelfAuthzEffectiveGrantReadResolveV1 => {
                Self::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1
            }
            Self::SelfBlobCommandPresignV1 => Self::SELF_BLOB_COMMAND_PRESIGN_V1,
            Self::SelfBlobCommandUploadV1 => Self::SELF_BLOB_COMMAND_UPLOAD_V1,
            Self::SelfBlobResourceGetV1 => Self::SELF_BLOB_RESOURCE_GET_V1,
            Self::SelfBlobResourceHeadV1 => Self::SELF_BLOB_RESOURCE_HEAD_V1,
            Self::SelfCallIceConfigurationReadResolveV1 => {
                Self::SELF_CALL_ICE_CONFIGURATION_READ_RESOLVE_V1
            }
            Self::SelfCallInvitationCommandSendV1 => Self::SELF_CALL_INVITATION_COMMAND_SEND_V1,
            Self::SelfCallMediaTokenExchangeIssueV1 => {
                Self::SELF_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1
            }
            Self::SelfCommittedEventDeliveryStatusResourceGetV1 => {
                Self::SELF_COMMITTED_EVENT_DELIVERY_STATUS_RESOURCE_GET_V1
            }
            Self::SelfCommittedEventReadScanV1 => Self::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            Self::SelfCommittedEventResourceGetV1 => Self::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
            Self::SelfCommittedEventStreamSubscribeV1 => {
                Self::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1
            }
            Self::SelfConsentCommandRequestV1 => Self::SELF_CONSENT_COMMAND_REQUEST_V1,
            Self::SelfConsentReadCurrentV1 => Self::SELF_CONSENT_READ_CURRENT_V1,
            Self::SelfConsentReadListV1 => Self::SELF_CONSENT_READ_LIST_V1,
            Self::SelfContactCommandRejectV1 => Self::SELF_CONTACT_COMMAND_REJECT_V1,
            Self::SelfContactCommandRequestV1 => Self::SELF_CONTACT_COMMAND_REQUEST_V1,
            Self::SelfContactCommandRespondV1 => Self::SELF_CONTACT_COMMAND_RESPOND_V1,
            Self::SelfContactCommandTombstoneV1 => Self::SELF_CONTACT_COMMAND_TOMBSTONE_V1,
            Self::SelfContactPrestateReadResolveV1 => Self::SELF_CONTACT_PRESTATE_READ_RESOLVE_V1,
            Self::SelfContactReadListV1 => Self::SELF_CONTACT_READ_LIST_V1,
            Self::SelfContactScopeCommandUpdateV1 => Self::SELF_CONTACT_SCOPE_COMMAND_UPDATE_V1,
            Self::SelfCurrentStateReadExactV1 => Self::SELF_CURRENT_STATE_READ_EXACT_V1,
            Self::SelfDeviceMessagesCommandAckV1 => Self::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
            Self::SelfDeviceMessagesCommandSendV1 => Self::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1,
            Self::SelfDeviceMessagesReadListV1 => Self::SELF_DEVICE_MESSAGES_READ_LIST_V1,
            Self::SelfDirectConversationReadResolveV1 => {
                Self::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1
            }
            Self::SelfEndpointReconfirmationCommandRegisterV1 => {
                Self::SELF_ENDPOINT_RECONFIRMATION_COMMAND_REGISTER_V1
            }
            Self::SelfEventsCommandSubmitV1 => Self::SELF_EVENTS_COMMAND_SUBMIT_V1,
            Self::SelfIdentityResolutionAuditReadListV1 => {
                Self::SELF_IDENTITY_RESOLUTION_AUDIT_READ_LIST_V1
            }
            Self::SelfInviteLocatorCommandIssueV1 => Self::SELF_INVITE_LOCATOR_COMMAND_ISSUE_V1,
            Self::SelfInviteLocatorCommandRevokeV1 => Self::SELF_INVITE_LOCATOR_COMMAND_REVOKE_V1,
            Self::SelfInviteLocatorReadListV1 => Self::SELF_INVITE_LOCATOR_READ_LIST_V1,
            Self::SelfInviteReceivePolicyResourceGetV1 => {
                Self::SELF_INVITE_RECEIVE_POLICY_RESOURCE_GET_V1
            }
            Self::SelfInviteReceivePolicyResourceReplaceV1 => {
                Self::SELF_INVITE_RECEIVE_POLICY_RESOURCE_REPLACE_V1
            }
            Self::SelfInvitesCommandDispatchV1 => Self::SELF_INVITES_COMMAND_DISPATCH_V1,
            Self::SelfKeysBackupCommandEraseV1 => Self::SELF_KEYS_BACKUP_COMMAND_ERASE_V1,
            Self::SelfKeysBackupCommandUnlockV1 => Self::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1,
            Self::SelfKeysBackupDeleteChallengeCommandIssueV1 => {
                Self::SELF_KEYS_BACKUP_DELETE_CHALLENGE_COMMAND_ISSUE_V1
            }
            Self::SelfKeysBackupReadListV1 => Self::SELF_KEYS_BACKUP_READ_LIST_V1,
            Self::SelfKeysBackupResourceReplaceV1 => Self::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1,
            Self::SelfKeysBackupUnlockChallengeCommandIssueV1 => {
                Self::SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1
            }
            Self::SelfKeysKeypackageClaimReadResolveV1 => {
                Self::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1
            }
            Self::SelfKeysKeypackageDisposalReadResolveV1 => {
                Self::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1
            }
            Self::SelfKeysKeypackagesCommandClaimV1 => Self::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
            Self::SelfKeysKeypackagesCommandConsumeV1 => {
                Self::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1
            }
            Self::SelfKeysKeypackagesCommandRevokeV1 => {
                Self::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1
            }
            Self::SelfKeysKeypackagesCommandUploadV1 => {
                Self::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1
            }
            Self::SelfKeysReadLookupV1 => Self::SELF_KEYS_READ_LOOKUP_V1,
            Self::SelfMediaServiceBindingReadResolveV1 => {
                Self::SELF_MEDIA_SERVICE_BINDING_READ_RESOLVE_V1
            }
            Self::SelfMlsContentRecoveryResourceGetV1 => {
                Self::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1
            }
            Self::SelfMlsGroupStateMaterialReadResolveV1 => {
                Self::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1
            }
            Self::SelfMlsJoinReceiptCommandIssueV1 => Self::SELF_MLS_JOIN_RECEIPT_COMMAND_ISSUE_V1,
            Self::SelfMlsRecoveryScopeCommandReconcileV1 => {
                Self::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1
            }
            Self::SelfMlsRemovalTargetReadResolveV1 => {
                Self::SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1
            }
            Self::SelfMlsRosterAuthorityReadResolveV1 => {
                Self::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1
            }
            Self::SelfReadCursorReadListV1 => Self::SELF_READ_CURSOR_READ_LIST_V1,
            Self::SelfRealmActorMaterialReadResolveV1 => {
                Self::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1
            }
            Self::SelfRealmJoinCommandPrepareV1 => Self::SELF_REALM_JOIN_COMMAND_PREPARE_V1,
            Self::SelfRealmJoinReadPreviewV1 => Self::SELF_REALM_JOIN_READ_PREVIEW_V1,
            Self::SelfRealmLinkReadListV1 => Self::SELF_REALM_LINK_READ_LIST_V1,
            Self::SelfRealmOrganizationReadListV1 => Self::SELF_REALM_ORGANIZATION_READ_LIST_V1,
            Self::SelfRealmStateSnapshotHeadReadResolveV1 => {
                Self::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1
            }
            Self::SelfRealmStateSnapshotResourceGetV1 => {
                Self::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1
            }
            Self::SelfRealmStreamReadListV1 => Self::SELF_REALM_STREAM_READ_LIST_V1,
            Self::SelfRecoveryPolicyResourceGetV1 => Self::SELF_RECOVERY_POLICY_RESOURCE_GET_V1,
            Self::SelfRecoverySessionCommandCreateV1 => {
                Self::SELF_RECOVERY_SESSION_COMMAND_CREATE_V1
            }
            Self::SelfRecoverySessionProofCommandSubmitV1 => {
                Self::SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1
            }
            Self::SelfRecoverySessionResourceGetV1 => Self::SELF_RECOVERY_SESSION_RESOURCE_GET_V1,
            Self::SelfSecurityTransactionCommandContinueV1 => {
                Self::SELF_SECURITY_TRANSACTION_COMMAND_CONTINUE_V1
            }
            Self::SelfSecurityTransactionCommandCreateV1 => {
                Self::SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1
            }
            Self::SelfSecurityTransactionResourceGetV1 => {
                Self::SELF_SECURITY_TRANSACTION_RESOURCE_GET_V1
            }
            Self::SelfSidecarCommandEnsureV1 => Self::SELF_SIDECAR_COMMAND_ENSURE_V1,
            Self::SelfSidecarReadListV1 => Self::SELF_SIDECAR_READ_LIST_V1,
            Self::SelfSidecarResourceGetV1 => Self::SELF_SIDECAR_RESOURCE_GET_V1,
            Self::SelfSignalCommandSendV1 => Self::SELF_SIGNAL_COMMAND_SEND_V1,
            Self::SelfSignalStreamSubscribeV1 => Self::SELF_SIGNAL_STREAM_SUBSCRIBE_V1,
            Self::SelfSignerKeysReadResolveV1 => Self::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
            Self::SelfSpaceReadListV1 => Self::SELF_SPACE_READ_LIST_V1,
            Self::SelfStrandReadListV1 => Self::SELF_STRAND_READ_LIST_V1,
            Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::EDGE_APPLET_ACTOR_READ_RESOLVE_V1 => Some(Self::EdgeAppletActorReadResolveV1),
            Self::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1 => {
                Some(Self::EdgeAppletAuthorityMaterialReadResolveV1)
            }
            Self::EDGE_APPLET_CONFIGURATION_COMMAND_EXECUTE_V1 => {
                Some(Self::EdgeAppletConfigurationCommandExecuteV1)
            }
            Self::EDGE_APPLET_GHOST_READ_RESOLVE_V1 => Some(Self::EdgeAppletGhostReadResolveV1),
            Self::EDGE_APPLET_PROTOCOL_RESOURCE_GET_V1 => {
                Some(Self::EdgeAppletProtocolResourceGetV1)
            }
            Self::EDGE_APPLET_READ_DESCRIBE_V1 => Some(Self::EdgeAppletReadDescribeV1),
            Self::EDGE_APPLET_READ_PING_V1 => Some(Self::EdgeAppletReadPingV1),
            Self::EDGE_APPLET_REALM_READ_RESOLVE_V1 => Some(Self::EdgeAppletRealmReadResolveV1),
            Self::EDGE_APPLET_THIRD_PARTY_LOCATION_READ_RESOLVE_V1 => {
                Some(Self::EdgeAppletThirdPartyLocationReadResolveV1)
            }
            Self::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1 => {
                Some(Self::EdgeAppletTransactionCommandSubmitV1)
            }
            Self::EDGE_CAPTURE_BLOB_COMMAND_UPLOAD_V1 => Some(Self::EdgeCaptureBlobCommandUploadV1),
            Self::EDGE_PUSH_COMMAND_NOTIFY_V1 => Some(Self::EdgePushCommandNotifyV1),
            Self::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_REGISTER_V1 => {
                Some(Self::EdgePushDeviceRegistrationCommandRegisterV1)
            }
            Self::EDGE_PUSH_DEVICE_REGISTRATION_COMMAND_UNREGISTER_V1 => {
                Some(Self::EdgePushDeviceRegistrationCommandUnregisterV1)
            }
            Self::EDGE_PUSH_REGISTRATION_COMMAND_APPLY_V1 => {
                Some(Self::EdgePushRegistrationCommandApplyV1)
            }
            Self::FIND_DIRECTORY_READ_DESCRIBE_V1 => Some(Self::FindDirectoryReadDescribeV1),
            Self::FIND_DIRECTORY_REALM_READ_RESOLVE_V1 => {
                Some(Self::FindDirectoryRealmReadResolveV1)
            }
            Self::FIND_DIRECTORY_REALM_READ_SEARCH_V1 => Some(Self::FindDirectoryRealmReadSearchV1),
            Self::GATE_ACCOUNT_AUTHENTICATION_HANDOFF_EXCHANGE_CREATE_V1 => {
                Some(Self::GateAccountAuthenticationHandoffExchangeCreateV1)
            }
            Self::GATE_ACCOUNT_COMMAND_LOGOUT_V1 => Some(Self::GateAccountCommandLogoutV1),
            Self::GATE_ACCOUNT_COMMAND_REGISTER_V1 => Some(Self::GateAccountCommandRegisterV1),
            Self::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_APPROVE_V1 => {
                Some(Self::GateAccountDevicePairingCommandApproveV1)
            }
            Self::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CLAIM_CODE_V1 => {
                Some(Self::GateAccountDevicePairingCommandClaimCodeV1)
            }
            Self::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CREATE_V1 => {
                Some(Self::GateAccountDevicePairingCommandCreateV1)
            }
            Self::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_CREATE_V1 => {
                Some(Self::GateAccountErasureRequestCommandCreateV1)
            }
            Self::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_RECOVER_V1 => {
                Some(Self::GateAccountErasureRequestCommandRecoverV1)
            }
            Self::GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1 => {
                Some(Self::GateAccountErasureRequestResourceGetV1)
            }
            Self::GATE_ACCOUNT_IDENTITY_CREATION_COMMAND_ABANDON_V1 => {
                Some(Self::GateAccountIdentityCreationCommandAbandonV1)
            }
            Self::GATE_ACCOUNT_READ_ONBOARDING_V1 => Some(Self::GateAccountReadOnboardingV1),
            Self::GATE_ACCOUNT_RECOVERY_COMPLETION_GRANT_COMMAND_ISSUE_V1 => {
                Some(Self::GateAccountRecoveryCompletionGrantCommandIssueV1)
            }
            Self::GATE_ACCOUNT_RECOVERY_POLICY_APPROVAL_COMMAND_ISSUE_V1 => {
                Some(Self::GateAccountRecoveryPolicyApprovalCommandIssueV1)
            }
            Self::GATE_ACCOUNT_SECURITY_ROTATION_APPROVAL_COMMAND_ISSUE_V1 => {
                Some(Self::GateAccountSecurityRotationApprovalCommandIssueV1)
            }
            Self::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1 => {
                Some(Self::GateAccountSessionGrantCommandIssueV1)
            }
            Self::GATE_ACCOUNT_SESSION_GRANT_COMMAND_REFRESH_V1 => {
                Some(Self::GateAccountSessionGrantCommandRefreshV1)
            }
            Self::GATE_ACCOUNT_SESSION_GRANT_COMMAND_REVOKE_V1 => {
                Some(Self::GateAccountSessionGrantCommandRevokeV1)
            }
            Self::GATE_STATION_ENDPOINT_RECONFIRMATION_COMMAND_EXCHANGE_V1 => {
                Some(Self::GateStationEndpointReconfirmationCommandExchangeV1)
            }
            Self::OPEN_DEVICE_PAIRING_READ_RESOLVE_V1 => Some(Self::OpenDevicePairingReadResolveV1),
            Self::OPEN_DEVICE_PAIRING_READ_STATUS_V1 => Some(Self::OpenDevicePairingReadStatusV1),
            Self::OPEN_INVITE_LOCATOR_READ_RESOLVE_V1 => Some(Self::OpenInviteLocatorReadResolveV1),
            Self::OPEN_MIMI_IDENTIFIER_READ_LOOKUP_V1 => Some(Self::OpenMimiIdentifierReadLookupV1),
            Self::OPEN_MIMI_PROVIDER_DIRECTORY_RESOURCE_GET_V1 => {
                Some(Self::OpenMimiProviderDirectoryResourceGetV1)
            }
            Self::OPEN_PRINCIPAL_RESOLUTION_RESOURCE_GET_V1 => {
                Some(Self::OpenPrincipalResolutionResourceGetV1)
            }
            Self::OPEN_REALM_AUTHORITY_BUNDLE_READ_RESOLVE_V1 => {
                Some(Self::OpenRealmAuthorityBundleReadResolveV1)
            }
            Self::OPEN_SERVICE_RESOLUTION_RESOURCE_GET_V1 => {
                Some(Self::OpenServiceResolutionResourceGetV1)
            }
            Self::PEER_ACCOUNT_STATUS_COMMAND_SUBMIT_V1 => {
                Some(Self::PeerAccountStatusCommandSubmitV1)
            }
            Self::PEER_ACCOUNT_STATUS_READ_RESOLVE_V1 => Some(Self::PeerAccountStatusReadResolveV1),
            Self::PEER_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1 => {
                Some(Self::PeerAgentActionRequestCommandSettleV1)
            }
            Self::PEER_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1 => {
                Some(Self::PeerAppletConfigurationCommandSubmitV1)
            }
            Self::PEER_CALL_INVITATION_COMMAND_RELAY_V1 => {
                Some(Self::PeerCallInvitationCommandRelayV1)
            }
            Self::PEER_CALL_INVITATION_ADMISSION_READ_RESOLVE_V1 => {
                Some(Self::PeerCallInvitationAdmissionReadResolveV1)
            }
            Self::PEER_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1 => {
                Some(Self::PeerCallMediaTokenExchangeIssueV1)
            }
            Self::PEER_COMMITTED_EVENT_READ_SCAN_V1 => Some(Self::PeerCommittedEventReadScanV1),
            Self::PEER_CONSENT_COMMAND_PROXY_V1 => Some(Self::PeerConsentCommandProxyV1),
            Self::PEER_CONSENT_COMMAND_REQUEST_V1 => Some(Self::PeerConsentCommandRequestV1),
            Self::PEER_CONSENT_EFFECT_COMMAND_PUBLISH_V1 => {
                Some(Self::PeerConsentEffectCommandPublishV1)
            }
            Self::PEER_CONSENT_READ_CURRENT_V1 => Some(Self::PeerConsentReadCurrentV1),
            Self::PEER_CONTACT_COMMAND_SUBMIT_V1 => Some(Self::PeerContactCommandSubmitV1),
            Self::PEER_CURRENT_STATE_READ_EXACT_V1 => Some(Self::PeerCurrentStateReadExactV1),
            Self::PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1 => {
                Some(Self::PeerErasureReceiptCommandSubmitV1)
            }
            Self::PEER_ERASURE_RECEIPT_RESOURCE_GET_V1 => {
                Some(Self::PeerErasureReceiptResourceGetV1)
            }
            Self::PEER_EVENTS_COMMAND_SUBMIT_V1 => Some(Self::PeerEventsCommandSubmitV1),
            Self::PEER_INVITES_COMMAND_SUBMIT_V1 => Some(Self::PeerInvitesCommandSubmitV1),
            Self::PEER_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1 => {
                Some(Self::PeerKeysKeypackageClaimReadResolveV1)
            }
            Self::PEER_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1 => {
                Some(Self::PeerKeysKeypackagesCommandClaimV1)
            }
            Self::PEER_KEYS_READ_LOOKUP_V1 => Some(Self::PeerKeysReadLookupV1),
            Self::PEER_MIMI_CONSENT_COMMAND_REQUEST_V1 => {
                Some(Self::PeerMimiConsentCommandRequestV1)
            }
            Self::PEER_MIMI_CONSENT_COMMAND_UPDATE_V1 => Some(Self::PeerMimiConsentCommandUpdateV1),
            Self::PEER_MIMI_KEY_MATERIAL_EXCHANGE_REQUEST_V1 => {
                Some(Self::PeerMimiKeyMaterialExchangeRequestV1)
            }
            Self::PEER_MIMI_MEDIA_COMMAND_PROXY_DOWNLOAD_V1 => {
                Some(Self::PeerMimiMediaCommandProxyDownloadV1)
            }
            Self::PEER_MIMI_MESSAGE_COMMAND_SUBMIT_V1 => Some(Self::PeerMimiMessageCommandSubmitV1),
            Self::PEER_MIMI_STRAND_COMMAND_NOTIFY_V1 => Some(Self::PeerMimiStrandCommandNotifyV1),
            Self::PEER_MIMI_STRAND_COMMAND_UPDATE_V1 => Some(Self::PeerMimiStrandCommandUpdateV1),
            Self::PEER_MLS_CLAIM_FINALITY_READ_RESOLVE_V1 => {
                Some(Self::PeerMlsClaimFinalityReadResolveV1)
            }
            Self::PEER_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1 => {
                Some(Self::PeerMlsGroupStateMaterialReadResolveV1)
            }
            Self::PEER_MLS_JOIN_FINALITY_READ_RESOLVE_V1 => {
                Some(Self::PeerMlsJoinFinalityReadResolveV1)
            }
            Self::PEER_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1 => {
                Some(Self::PeerMlsRecoveryScopeCommandReconcileV1)
            }
            Self::PEER_MLS_REMOVAL_TARGET_READ_RESOLVE_V1 => {
                Some(Self::PeerMlsRemovalTargetReadResolveV1)
            }
            Self::PEER_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1 => {
                Some(Self::PeerMlsRosterAuthorityReadResolveV1)
            }
            Self::PEER_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1 => {
                Some(Self::PeerRealmActorMaterialReadResolveV1)
            }
            Self::PEER_REALM_AUTHORITY_COMMAND_HANDOFF_V1 => {
                Some(Self::PeerRealmAuthorityCommandHandoffV1)
            }
            Self::PEER_REALM_JOIN_READ_BOOTSTRAP_V1 => Some(Self::PeerRealmJoinReadBootstrapV1),
            Self::PEER_REALM_JOIN_READ_PREVIEW_V1 => Some(Self::PeerRealmJoinReadPreviewV1),
            Self::PEER_SIGNAL_COMMAND_RELAY_V1 => Some(Self::PeerSignalCommandRelayV1),
            Self::ROOT_IDENTITY_DID_OPERATION_COMMAND_SUBMIT_V1 => {
                Some(Self::RootIdentityDidOperationCommandSubmitV1)
            }
            Self::ROOT_IDENTITY_DOCUMENT_READ_RESOLVE_V1 => {
                Some(Self::RootIdentityDocumentReadResolveV1)
            }
            Self::ROOT_IDENTITY_LOG_READ_LIST_V1 => Some(Self::RootIdentityLogReadListV1),
            Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_ENSURE_V1 => {
                Some(Self::RootIdentityOrganizationRegistrationCommandEnsureV1)
            }
            Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_PREPARE_V1 => {
                Some(Self::RootIdentityOrganizationRegistrationCommandPrepareV1)
            }
            Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_COMMAND_REVOKE_V1 => {
                Some(Self::RootIdentityOrganizationRegistrationCommandRevokeV1)
            }
            Self::ROOT_IDENTITY_ORGANIZATION_REGISTRATION_RESOURCE_GET_V1 => {
                Some(Self::RootIdentityOrganizationRegistrationResourceGetV1)
            }
            Self::ROOT_IDENTITY_READ_DESCRIBE_V1 => Some(Self::RootIdentityReadDescribeV1),
            Self::ROOT_IDENTITY_READ_RESOLVE_V1 => Some(Self::RootIdentityReadResolveV1),
            Self::ROOT_IDENTITY_RECEIPT_READ_LIST_V1 => Some(Self::RootIdentityReceiptReadListV1),
            Self::ROOT_IDENTITY_SERVICE_REGISTRATION_COMMAND_ENSURE_V1 => {
                Some(Self::RootIdentityServiceRegistrationCommandEnsureV1)
            }
            Self::ROOT_IDENTITY_SERVICE_REGISTRATION_READ_RESOLVE_V1 => {
                Some(Self::RootIdentityServiceRegistrationReadResolveV1)
            }
            Self::SELF_ACCOUNT_CURRENT_PRINCIPAL_RESOURCE_GET_V1 => {
                Some(Self::SelfAccountCurrentPrincipalResourceGetV1)
            }
            Self::SELF_ACCOUNT_READ_VIEWER_V1 => Some(Self::SelfAccountReadViewerV1),
            Self::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1 => Some(Self::SelfAccountStreamSubscribeV1),
            Self::SELF_ACCOUNT_DATA_ENTRY_COMMAND_DISMISS_V1 => {
                Some(Self::SelfAccountDataEntryCommandDismissV1)
            }
            Self::SELF_ACCOUNT_DATA_READ_LIST_V1 => Some(Self::SelfAccountDataReadListV1),
            Self::SELF_ACCOUNT_DATA_RESOURCE_GET_V1 => Some(Self::SelfAccountDataResourceGetV1),
            Self::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1 => {
                Some(Self::SelfActorPrivateEventsCommandSubmitV1)
            }
            Self::SELF_ACTOR_PROFILE_READ_RESOLVE_V1 => Some(Self::SelfActorProfileReadResolveV1),
            Self::SELF_AGENT_ACTION_REQUEST_COMMAND_SETTLE_V1 => {
                Some(Self::SelfAgentActionRequestCommandSettleV1)
            }
            Self::SELF_AGENT_ACTION_REQUEST_READ_LIST_V1 => {
                Some(Self::SelfAgentActionRequestReadListV1)
            }
            Self::SELF_AGENT_COMMAND_PROVISION_V1 => Some(Self::SelfAgentCommandProvisionV1),
            Self::SELF_AGENT_PARTICIPATION_RESOURCE_GET_V1 => {
                Some(Self::SelfAgentParticipationResourceGetV1)
            }
            Self::SELF_AGENT_READ_LIST_V1 => Some(Self::SelfAgentReadListV1),
            Self::SELF_AGENT_RESOURCE_GET_V1 => Some(Self::SelfAgentResourceGetV1),
            Self::SELF_APPLET_COMMAND_INSTALL_V1 => Some(Self::SelfAppletCommandInstallV1),
            Self::SELF_APPLET_COMMAND_REVOKE_V1 => Some(Self::SelfAppletCommandRevokeV1),
            Self::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1 => {
                Some(Self::SelfAppletConfigurationCommandSubmitV1)
            }
            Self::SELF_APPLET_INSTALL_READ_PREVIEW_V1 => Some(Self::SelfAppletInstallReadPreviewV1),
            Self::SELF_APPLET_REVOKE_READ_PREVIEW_V1 => Some(Self::SelfAppletRevokeReadPreviewV1),
            Self::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1 => {
                Some(Self::SelfAuthzEffectiveGrantReadResolveV1)
            }
            Self::SELF_BLOB_COMMAND_PRESIGN_V1 => Some(Self::SelfBlobCommandPresignV1),
            Self::SELF_BLOB_COMMAND_UPLOAD_V1 => Some(Self::SelfBlobCommandUploadV1),
            Self::SELF_BLOB_RESOURCE_GET_V1 => Some(Self::SelfBlobResourceGetV1),
            Self::SELF_BLOB_RESOURCE_HEAD_V1 => Some(Self::SelfBlobResourceHeadV1),
            Self::SELF_CALL_ICE_CONFIGURATION_READ_RESOLVE_V1 => {
                Some(Self::SelfCallIceConfigurationReadResolveV1)
            }
            Self::SELF_CALL_INVITATION_COMMAND_SEND_V1 => {
                Some(Self::SelfCallInvitationCommandSendV1)
            }
            Self::SELF_CALL_MEDIA_TOKEN_EXCHANGE_ISSUE_V1 => {
                Some(Self::SelfCallMediaTokenExchangeIssueV1)
            }
            Self::SELF_COMMITTED_EVENT_DELIVERY_STATUS_RESOURCE_GET_V1 => {
                Some(Self::SelfCommittedEventDeliveryStatusResourceGetV1)
            }
            Self::SELF_COMMITTED_EVENT_READ_SCAN_V1 => Some(Self::SelfCommittedEventReadScanV1),
            Self::SELF_COMMITTED_EVENT_RESOURCE_GET_V1 => {
                Some(Self::SelfCommittedEventResourceGetV1)
            }
            Self::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1 => {
                Some(Self::SelfCommittedEventStreamSubscribeV1)
            }
            Self::SELF_CONSENT_COMMAND_REQUEST_V1 => Some(Self::SelfConsentCommandRequestV1),
            Self::SELF_CONSENT_READ_CURRENT_V1 => Some(Self::SelfConsentReadCurrentV1),
            Self::SELF_CONSENT_READ_LIST_V1 => Some(Self::SelfConsentReadListV1),
            Self::SELF_CONTACT_COMMAND_REJECT_V1 => Some(Self::SelfContactCommandRejectV1),
            Self::SELF_CONTACT_COMMAND_REQUEST_V1 => Some(Self::SelfContactCommandRequestV1),
            Self::SELF_CONTACT_COMMAND_RESPOND_V1 => Some(Self::SelfContactCommandRespondV1),
            Self::SELF_CONTACT_COMMAND_TOMBSTONE_V1 => Some(Self::SelfContactCommandTombstoneV1),
            Self::SELF_CONTACT_PRESTATE_READ_RESOLVE_V1 => {
                Some(Self::SelfContactPrestateReadResolveV1)
            }
            Self::SELF_CONTACT_READ_LIST_V1 => Some(Self::SelfContactReadListV1),
            Self::SELF_CONTACT_SCOPE_COMMAND_UPDATE_V1 => {
                Some(Self::SelfContactScopeCommandUpdateV1)
            }
            Self::SELF_CURRENT_STATE_READ_EXACT_V1 => Some(Self::SelfCurrentStateReadExactV1),
            Self::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1 => Some(Self::SelfDeviceMessagesCommandAckV1),
            Self::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1 => {
                Some(Self::SelfDeviceMessagesCommandSendV1)
            }
            Self::SELF_DEVICE_MESSAGES_READ_LIST_V1 => Some(Self::SelfDeviceMessagesReadListV1),
            Self::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1 => {
                Some(Self::SelfDirectConversationReadResolveV1)
            }
            Self::SELF_ENDPOINT_RECONFIRMATION_COMMAND_REGISTER_V1 => {
                Some(Self::SelfEndpointReconfirmationCommandRegisterV1)
            }
            Self::SELF_EVENTS_COMMAND_SUBMIT_V1 => Some(Self::SelfEventsCommandSubmitV1),
            Self::SELF_IDENTITY_RESOLUTION_AUDIT_READ_LIST_V1 => {
                Some(Self::SelfIdentityResolutionAuditReadListV1)
            }
            Self::SELF_INVITE_LOCATOR_COMMAND_ISSUE_V1 => {
                Some(Self::SelfInviteLocatorCommandIssueV1)
            }
            Self::SELF_INVITE_LOCATOR_COMMAND_REVOKE_V1 => {
                Some(Self::SelfInviteLocatorCommandRevokeV1)
            }
            Self::SELF_INVITE_LOCATOR_READ_LIST_V1 => Some(Self::SelfInviteLocatorReadListV1),
            Self::SELF_INVITE_RECEIVE_POLICY_RESOURCE_GET_V1 => {
                Some(Self::SelfInviteReceivePolicyResourceGetV1)
            }
            Self::SELF_INVITE_RECEIVE_POLICY_RESOURCE_REPLACE_V1 => {
                Some(Self::SelfInviteReceivePolicyResourceReplaceV1)
            }
            Self::SELF_INVITES_COMMAND_DISPATCH_V1 => Some(Self::SelfInvitesCommandDispatchV1),
            Self::SELF_KEYS_BACKUP_COMMAND_ERASE_V1 => Some(Self::SelfKeysBackupCommandEraseV1),
            Self::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1 => Some(Self::SelfKeysBackupCommandUnlockV1),
            Self::SELF_KEYS_BACKUP_DELETE_CHALLENGE_COMMAND_ISSUE_V1 => {
                Some(Self::SelfKeysBackupDeleteChallengeCommandIssueV1)
            }
            Self::SELF_KEYS_BACKUP_READ_LIST_V1 => Some(Self::SelfKeysBackupReadListV1),
            Self::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1 => {
                Some(Self::SelfKeysBackupResourceReplaceV1)
            }
            Self::SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1 => {
                Some(Self::SelfKeysBackupUnlockChallengeCommandIssueV1)
            }
            Self::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1 => {
                Some(Self::SelfKeysKeypackageClaimReadResolveV1)
            }
            Self::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1 => {
                Some(Self::SelfKeysKeypackageDisposalReadResolveV1)
            }
            Self::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1 => {
                Some(Self::SelfKeysKeypackagesCommandClaimV1)
            }
            Self::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1 => {
                Some(Self::SelfKeysKeypackagesCommandConsumeV1)
            }
            Self::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1 => {
                Some(Self::SelfKeysKeypackagesCommandRevokeV1)
            }
            Self::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1 => {
                Some(Self::SelfKeysKeypackagesCommandUploadV1)
            }
            Self::SELF_KEYS_READ_LOOKUP_V1 => Some(Self::SelfKeysReadLookupV1),
            Self::SELF_MEDIA_SERVICE_BINDING_READ_RESOLVE_V1 => {
                Some(Self::SelfMediaServiceBindingReadResolveV1)
            }
            Self::SELF_MLS_CONTENT_RECOVERY_RESOURCE_GET_V1 => {
                Some(Self::SelfMlsContentRecoveryResourceGetV1)
            }
            Self::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1 => {
                Some(Self::SelfMlsGroupStateMaterialReadResolveV1)
            }
            Self::SELF_MLS_JOIN_RECEIPT_COMMAND_ISSUE_V1 => {
                Some(Self::SelfMlsJoinReceiptCommandIssueV1)
            }
            Self::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1 => {
                Some(Self::SelfMlsRecoveryScopeCommandReconcileV1)
            }
            Self::SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1 => {
                Some(Self::SelfMlsRemovalTargetReadResolveV1)
            }
            Self::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1 => {
                Some(Self::SelfMlsRosterAuthorityReadResolveV1)
            }
            Self::SELF_READ_CURSOR_READ_LIST_V1 => Some(Self::SelfReadCursorReadListV1),
            Self::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1 => {
                Some(Self::SelfRealmActorMaterialReadResolveV1)
            }
            Self::SELF_REALM_JOIN_COMMAND_PREPARE_V1 => Some(Self::SelfRealmJoinCommandPrepareV1),
            Self::SELF_REALM_JOIN_READ_PREVIEW_V1 => Some(Self::SelfRealmJoinReadPreviewV1),
            Self::SELF_REALM_LINK_READ_LIST_V1 => Some(Self::SelfRealmLinkReadListV1),
            Self::SELF_REALM_ORGANIZATION_READ_LIST_V1 => {
                Some(Self::SelfRealmOrganizationReadListV1)
            }
            Self::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1 => {
                Some(Self::SelfRealmStateSnapshotHeadReadResolveV1)
            }
            Self::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1 => {
                Some(Self::SelfRealmStateSnapshotResourceGetV1)
            }
            Self::SELF_REALM_STREAM_READ_LIST_V1 => Some(Self::SelfRealmStreamReadListV1),
            Self::SELF_RECOVERY_POLICY_RESOURCE_GET_V1 => {
                Some(Self::SelfRecoveryPolicyResourceGetV1)
            }
            Self::SELF_RECOVERY_SESSION_COMMAND_CREATE_V1 => {
                Some(Self::SelfRecoverySessionCommandCreateV1)
            }
            Self::SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1 => {
                Some(Self::SelfRecoverySessionProofCommandSubmitV1)
            }
            Self::SELF_RECOVERY_SESSION_RESOURCE_GET_V1 => {
                Some(Self::SelfRecoverySessionResourceGetV1)
            }
            Self::SELF_SECURITY_TRANSACTION_COMMAND_CONTINUE_V1 => {
                Some(Self::SelfSecurityTransactionCommandContinueV1)
            }
            Self::SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1 => {
                Some(Self::SelfSecurityTransactionCommandCreateV1)
            }
            Self::SELF_SECURITY_TRANSACTION_RESOURCE_GET_V1 => {
                Some(Self::SelfSecurityTransactionResourceGetV1)
            }
            Self::SELF_SIDECAR_COMMAND_ENSURE_V1 => Some(Self::SelfSidecarCommandEnsureV1),
            Self::SELF_SIDECAR_READ_LIST_V1 => Some(Self::SelfSidecarReadListV1),
            Self::SELF_SIDECAR_RESOURCE_GET_V1 => Some(Self::SelfSidecarResourceGetV1),
            Self::SELF_SIGNAL_COMMAND_SEND_V1 => Some(Self::SelfSignalCommandSendV1),
            Self::SELF_SIGNAL_STREAM_SUBSCRIBE_V1 => Some(Self::SelfSignalStreamSubscribeV1),
            Self::SELF_SIGNER_KEYS_READ_RESOLVE_V1 => Some(Self::SelfSignerKeysReadResolveV1),
            Self::SELF_SPACE_READ_LIST_V1 => Some(Self::SelfSpaceReadListV1),
            Self::SELF_STRAND_READ_LIST_V1 => Some(Self::SelfStrandReadListV1),
            Self::SERVER_READ_DESCRIBE_V1 => Some(Self::ServerReadDescribeV1),
            _ => None,
        }
    }

    pub fn from_http_request(method: &str, path: &str) -> Option<Self> {
        let specificity = SERVICE_OPERATION_DESCRIPTORS
            .iter()
            .filter(|descriptor| {
                descriptor.http_method == method
                    && http_path_template_matches(descriptor.http_path, path)
            })
            .map(|descriptor| {
                descriptor
                    .http_path
                    .bytes()
                    .filter(|byte| *byte == b'{')
                    .count()
            })
            .min()?;
        let mut matches = SERVICE_OPERATION_DESCRIPTORS.iter().filter(|descriptor| {
            descriptor.http_method == method
                && http_path_template_matches(descriptor.http_path, path)
                && descriptor
                    .http_path
                    .bytes()
                    .filter(|byte| *byte == b'{')
                    .count()
                    == specificity
        });
        let selected = matches.next()?.id;
        matches.next().is_none().then_some(selected)
    }

    pub fn matches_http_request(self, method: &str, path: &str) -> bool {
        let descriptor = self.descriptor();
        descriptor.http_method == method && http_path_template_matches(descriptor.http_path, path)
    }
    pub fn descriptor(self) -> &'static ServiceOperationDescriptor {
        &SERVICE_OPERATION_DESCRIPTORS[self as usize]
    }
}

impl std::fmt::Display for ServiceOperationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl Serialize for ServiceOperationId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for ServiceOperationId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown service operation id: {raw}")))
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for ServiceOperationId {
    fn to_schema(
        _components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Object::new()
            .schema_type(salvo_oapi::schema::BasicType::String)
            .enum_values(Self::ALL.iter().map(|value| value.as_str()))
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for ServiceOperationId {
    fn compose(
        components: &mut salvo_oapi::Components,
        generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        let _ = generics;
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

pub const SERVICE_OPERATION_DESCRIPTORS: &[ServiceOperationDescriptor] = &[
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletActorReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/edge/applets/actors/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_actor_resolve_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_actor_view",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletAuthorityMaterialReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/edge/applets/{applet_id}/authority-material/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/applet-authority-material.schema.json#/$defs/applet_authority_material_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-authority-material.schema.json#/$defs/applet_authority_material_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("Read-only authorized exact material."),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletConfigurationCommandExecuteV1,
        http_method: "POST",
        http_path: "/_arkret/edge/applets/configurations/execute",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_execution_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "Private bounded configuration intent, result and delivery state only; no Event, account, membership or business grant is implicitly accepted.",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletGhostReadResolveV1,
        http_method: "GET",
        http_path: "/_arkret/edge/applets/ghosts/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_ghost_lookup_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletProtocolResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/edge/applets/protocols/{protocol}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_protocol_metadata",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletReadDescribeV1,
        http_method: "GET",
        http_path: "/_arkret/edge/applets/describe",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "service_describe",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/service-describe.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletReadPingV1,
        http_method: "GET",
        http_path: "/_arkret/edge/applets/ping",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_ping_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletRealmReadResolveV1,
        http_method: "GET",
        http_path: "/_arkret/edge/applets/realms/{realm_id_or_alias}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_realm_view",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletThirdPartyLocationReadResolveV1,
        http_method: "GET",
        http_path: "/_arkret/edge/applets/third-party-locations/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_location_view",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeAppletTransactionCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/edge/applets/transactions",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgeCaptureBlobCommandUploadV1,
        http_method: "POST",
        http_path: "/_arkret/edge/capture-blobs/upload",
        body_class: Some("binary_stream"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/blob-operations.schema.json#/$defs/capture_blob_upload_request_body",
        ),
        response_schema_ref: Some(
            "schemas/blob-operations.schema.json#/$defs/blob_upload_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgePushCommandNotifyV1,
        http_method: "POST",
        http_path: "/_arkret/edge/push/notify",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_notify_request_body",
        ),
        response_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_notify_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
        http_method: "POST",
        http_path: "/_arkret/edge/push/device-registrations/register",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("request_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_register_device_request_body",
        ),
        response_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_register_device_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.edge.push.device_registration.command.register.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::ActorPrivateEvent,
            target: Some(DurableEventTarget::Static(&["ak.device.push_route"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgePushDeviceRegistrationCommandUnregisterV1,
        http_method: "POST",
        http_path: "/_arkret/edge/push/device-registrations/unregister",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "empty_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_unregister_device_request_body",
        ),
        response_schema_ref: None,
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.edge.push.device_registration.command.unregister.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::ActorPrivateEvent,
            target: Some(DurableEventTarget::Static(&["ak.device.push_route"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::EdgePushRegistrationCommandApplyV1,
        http_method: "POST",
        http_path: "/_arkret/edge/push/registrations/apply",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_registration_handoff_request_body",
        ),
        response_schema_ref: Some(
            "schemas/push-operations.schema.json#/$defs/push_registration_handoff_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.edge.push.registration.command.apply.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "persists_only_gateway_local_provider_route_tenant_tombstone_and_signed_installation_receipt",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::FindDirectoryReadDescribeV1,
        http_method: "GET",
        http_path: "/_arkret/find/directory/describe",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "service_describe",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/service-describe.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::FindDirectoryRealmReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/find/directory/realms/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/directory-operations.schema.json#/$defs/directory_resolve_realm_request_body",
        ),
        response_schema_ref: Some(
            "schemas/directory-operations.schema.json#/$defs/public_realm_directory_entry",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::FindDirectoryRealmReadSearchV1,
        http_method: "POST",
        http_path: "/_arkret/find/directory/realms/search",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/directory-operations.schema.json#/$defs/directory_search_realms_request_body",
        ),
        response_schema_ref: Some(
            "schemas/directory-operations.schema.json#/$defs/directory_realm_search_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountAuthenticationHandoffExchangeCreateV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/authentication-handoffs",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("request_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_handoff_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_handoff_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "persists_only_service_local_dpop_handoff_lease_fence_and_account_binding_state_no_event_is_authored",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountCommandLogoutV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/logout",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/AccountLogoutRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/AccountLogoutResponseBody",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.command.logout.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"terminal_outcomes\":[\"session_grant_replay_indeterminate\"]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountCommandRegisterV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/register",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_register_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_register_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.command.register.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"terminal_outcomes\":[\"session_grant_replay_expired\",\"session_grant_replay_terminal\",\"session_grant_replay_indeterminate\"]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&[
                "ak.realm.create",
                "ak.device.authorize",
            ])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountDevicePairingCommandApproveV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/device-pairings/approve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/account_device_pair_request_body",
        ),
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/account_device_pair_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&["ak.device.authorize"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountDevicePairingCommandClaimCodeV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/device-pairings/claim-code",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_code_claim_request_body",
        ),
        response_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_code_claim_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.device_pairing.command.claim_code.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_pairing_claim_reservation_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountDevicePairingCommandCreateV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/device-pairings",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_create_request_body",
        ),
        response_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_create_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.device_pairing.command.create.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountErasureRequestCommandCreateV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/erasure-requests",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("request_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_request_erasure_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_request_erasure_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("records_only_a_service_local_erasure_intent_no_event_is_authored"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountErasureRequestCommandRecoverV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/erasure-requests/recover",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_erasure_recover_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_request_erasure_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("reads_only_the_existing_account_erasure_application_and_its_receipts"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountErasureRequestResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/gate/account/erasure-requests/{request_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_erasure_status_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("reads_only_the_existing_account_erasure_application_and_its_receipts"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountIdentityCreationCommandAbandonV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/identity-creations/abandon",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("request_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/identity_abandonment_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/identity_abandonment_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "records_only_a_service_local_orphan_anchor_tombstone_audit_reservation_and_releases_the_identity_creation_lease_no_event_is_authored",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountReadOnboardingV1,
        http_method: "GET",
        http_path: "/_arkret/gate/account/onboarding",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_onboarding_state",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("reads_only_the_current_service_local_account_onboarding_projection"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountRecoveryCompletionGrantCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/recovery-completion-grants/issue",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/recovery-authority.schema.json#/$defs/recovery_completion_grant_request_body",
        ),
        response_schema_ref: Some(
            "schemas/recovery-authority.schema.json#/$defs/issue_recovery_completion_grant_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountRecoveryPolicyApprovalCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/recovery-policy-approvals",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval_request_body",
        ),
        response_schema_ref: Some(
            "schemas/recovery-policy.schema.json#/$defs/recovery_policy_approval",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.recovery_policy_approval.command.issue.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountSecurityRotationApprovalCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/security-rotation-approvals",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/security-transaction.schema.json#/$defs/security_rotation_approval_request_body",
        ),
        response_schema_ref: Some(
            "schemas/security-transaction.schema.json#/$defs/security_rotation_aa_approval",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.security_rotation_approval.command.issue.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountSessionGrantCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/session-grants",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantResponseBody",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.session_grant.command.issue.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"terminal_outcomes\":[\"session_grant_replay_expired\",\"session_grant_replay_terminal\",\"session_grant_replay_indeterminate\"]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountSessionGrantCommandRefreshV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/session-grants/refresh",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantRefreshRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantResponseBody",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.session_grant.command.refresh.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"terminal_outcomes\":[\"session_grant_replay_expired\",\"session_grant_replay_terminal\",\"session_grant_replay_indeterminate\"]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateAccountSessionGrantCommandRevokeV1,
        http_method: "POST",
        http_path: "/_arkret/gate/account/session-grants/revoke",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/session_revoke_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/session_revoke_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.account.session_grant.command.revoke.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"terminal_outcomes\":[\"session_grant_replay_indeterminate\"]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::GateStationEndpointReconfirmationCommandExchangeV1,
        http_method: "POST",
        http_path: "/_arkret/gate/station/endpoint-reconfirmations/exchange",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_exchange_request_body",
        ),
        response_schema_ref: Some(
            "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.gate.station.endpoint_reconfirmation.command.exchange.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_pending_reconfirmation_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenDevicePairingReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/open/device-pairings/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_resolve_request_body",
        ),
        response_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_resolve_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenDevicePairingReadStatusV1,
        http_method: "POST",
        http_path: "/_arkret/open/device-pairings/status",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_status_request_body",
        ),
        response_schema_ref: Some(
            "schemas/device-pairing.schema.json#/$defs/device_pairing_status_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenInviteLocatorReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/open/invite-locators/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/principal-locator.schema.json#/$defs/principal_locator_resolve_request_body",
        ),
        response_schema_ref: Some("schemas/principal-locator.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenMimiIdentifierReadLookupV1,
        http_method: "POST",
        http_path: "/_arkret/open/mimi/identifiers/lookup",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_identifier_query_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_identifier_query_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenMimiProviderDirectoryResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/open/mimi/provider-directory",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/mimi-interop.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenPrincipalResolutionResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/open/principals/{principal_id}/resolution",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/identity-resolution.schema.json#/$defs/public_principal_resolution",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenRealmAuthorityBundleReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/open/realm-authority-bundles/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/realm_authority_bundle_request_body",
        ),
        response_schema_ref: Some("schemas/realm-authority-bundle.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::OpenServiceResolutionResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/open/services/{service_id}/resolution",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/identity-resolution.schema.json#/$defs/authenticated_service_resolution",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerAccountStatusCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/account-status",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_status_publication",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_status_publication_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "replicates_an_existing_account_authority_issuer_record_without_authoring_an_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerAccountStatusReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/account-status/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_status_resolve_request_body",
        ),
        response_schema_ref: Some(
            "schemas/account-operations.schema.json#/$defs/account_status_resolve_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerAgentActionRequestCommandSettleV1,
        http_method: "POST",
        http_path: "/_arkret/peer/agent-action-requests/settle",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(131072),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_action_request_settle_request_body",
        ),
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_action_request_decision",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "service_local_terminal_decision_under_the_original_request_event_lock_no_client_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerAppletConfigurationCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/applets/{applet_id}/configurations",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(262144),
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/applet-configuration-operations.schema.json#/$defs/peer_applet_configuration_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "Private bounded configuration intent, result and delivery state only; no Event, account, membership or business grant is implicitly accepted.",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerCallInvitationCommandRelayV1,
        http_method: "POST",
        http_path: "/_arkret/peer/calls/invitations/relay",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(131072),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/call-invitation-operations.schema.json#/$defs/send_request_body",
        ),
        response_schema_ref: Some(
            "schemas/call-invitation-operations.schema.json#/$defs/send_response_body",
        ),
        uncertain_outcome: Some("{\"strategy\":\"drop_unconfirmed\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("ephemeral_invitation_is_not_a_consent_ledger_or_durable_participant"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerCallInvitationAdmissionReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/calls/invitations/admission/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(131072),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/call-invitation-operations.schema.json#/$defs/admission_request_body",
        ),
        response_schema_ref: Some(
            "schemas/call-invitation-operations.schema.json#/$defs/admission_decision",
        ),
        uncertain_outcome: Some("{\"strategy\":\"drop_unconfirmed\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("ephemeral_invitation_is_not_a_consent_ledger_or_durable_participant"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerCallMediaTokenExchangeIssueV1,
        http_method: "POST",
        http_path: "/_arkret/peer/calls/media-tokens/issue",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/media-operations.schema.json#/$defs/peer_call_media_token_request_body",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeResponseBody",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.call.media_token.exchange.issue.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerCommittedEventReadScanV1,
        http_method: "POST",
        http_path: "/_arkret/peer/streams/scan",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/peer_stream_scan_request_body",
        ),
        response_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/peer_stream_scan_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerConsentCommandProxyV1,
        http_method: "POST",
        http_path: "/_arkret/peer/consents/proxy",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("nonce"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/consent-private-operations.schema.json#/$defs/proxy_request_body",
        ),
        response_schema_ref: Some(
            "schemas/consent-private-operations.schema.json#/$defs/proxy_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "read_or_authority_local_private_queue_policy_and_delivery_effects_no_synthetic_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerConsentCommandRequestV1,
        http_method: "POST",
        http_path: "/_arkret/peer/consents/request",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/peer_consent_request_body",
        ),
        response_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/consent_request_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.consent.command.request.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"verification_operations\":[]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerConsentEffectCommandPublishV1,
        http_method: "POST",
        http_path: "/_arkret/peer/consents/effects/publish",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(1048576),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("nonce"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/consent-private-operations.schema.json#/$defs/effects_publish_request_body",
        ),
        response_schema_ref: Some(
            "schemas/consent-private-operations.schema.json#/$defs/effects_publish_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "projects_existing_authority_accepted_private_cells_and_station_cas_cursor_without_new_business_cas_or_synthetic_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerConsentReadCurrentV1,
        http_method: "POST",
        http_path: "/_arkret/peer/consents/current",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/consent_current_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/consent_current_read_response_body",
        ),
        uncertain_outcome: Some("{\"strategy\":\"requery\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("holder_private_current_read_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerContactCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/contacts",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/peer_contact_submit_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/peer_contact_submit_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("delivers_existing_signed_fact_without_committing_a_local_event"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerCurrentStateReadExactV1,
        http_method: "POST",
        http_path: "/_arkret/peer/current-state/exact",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/exact-current-state-read.schema.json#/$defs/peer_exact_current_state_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("read_only_exact_current_projection_no_event_or_durable_mutation"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerErasureReceiptCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/erasure-receipts",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some("schemas/erasure-receipt.schema.json"),
        response_schema_ref: Some(
            "schemas/erasure-receipt-operations.schema.json#/$defs/erasure_receipt_submit_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "accepts_a_signed_terminal_outcome_and_never_triggers_erasure_or_authors_an_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerErasureReceiptResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/peer/erasure-receipts/{receipt_id}",
        body_class: Some("none"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/erasure-receipt.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerEventsCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/events",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body",
        ),
        response_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::Branched,
            target: None,
            rationale: None,
            branch_contract_json: Some(
                "{\"discriminator\":{\"description\":\"Closed peer ingress semantic branch. Schema validation proves that final otherwise can only be registered_atomic_unit.\",\"request_path\":\"/submission_kind\"},\"effect_branches\":[{\"effect\":{\"event_kind_sources\":[\"$request.event_submission.event.kind\",\"$request.mls_submission.commit_event.kind\",\"$request.direct_conversation_founding_forward.unit.events[*].event.kind\"],\"kind\":\"event_log\",\"rationale\":\"Only the verified current governance Station performs first admission and signs the new StreamCommit.\"},\"equals\":\"authority_forward\"},{\"effect\":{\"kind\":\"none\",\"rationale\":\"stores_exact_source_committed_replicas_without_new_event_finality_resigning_or_second_fanout\"},\"equals\":\"committed_replication\"},{\"effect\":{\"kind\":\"none\",\"rationale\":\"atomically_materializes_a_registered_source_committed_unit_without_new_event_finality_resigning_or_second_fanout\"},\"otherwise\":true}]}",
            ),
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerInvitesCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/invites",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some("schemas/invite-delivery-request.schema.json"),
        response_schema_ref: Some(
            "schemas/invite-delivery-request.schema.json#/$defs/invite_delivery_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("delivers_existing_signed_event_without_committing_a_local_event"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerKeysKeypackageClaimReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/keys/keypackage-claims/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_query_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_query_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerKeysKeypackagesCommandClaimV1,
        http_method: "POST",
        http_path: "/_arkret/peer/keys/keypackages/claim",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_command_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.keys.keypackages.command.claim.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerKeysReadLookupV1,
        http_method: "POST",
        http_path: "/_arkret/peer/keys/lookup",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/peer_keys_query_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/peer_keys_query_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiConsentCommandRequestV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/consents/request",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_request_consent_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_request_consent_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.mimi.consent.command.request.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"verification_operations\":[]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiConsentCommandUpdateV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/consents/update",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_update_consent_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_update_consent_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.mimi.consent.command.update.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Dynamic(
                "$request.consent_event.event.kind",
            )),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiKeyMaterialExchangeRequestV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/key-material/request",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/peer_keypackages_claim_command_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.mimi.key_material.exchange.request.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiMediaCommandProxyDownloadV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/media/proxy-download",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_proxy_download_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_proxy_download_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.mimi.media.command.proxy_download.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiMessageCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/strands/{strand_id}/messages",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_submit_message_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_submit_message_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.mimi.message.command.submit.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Dynamic(
                "$request.event_submission.event.kind",
            )),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiStrandCommandNotifyV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/strands/{strand_id}/notify",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_notify_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_notify_response_body",
        ),
        uncertain_outcome: Some("{\"strategy\":\"drop_unconfirmed\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMimiStrandCommandUpdateV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mimi/strands/{strand_id}/update",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_room_update_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mimi-operations.schema.json#/$defs/mimi_room_update_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.peer.mimi.strand.command.update.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::Branched,
            target: None,
            rationale: None,
            branch_contract_json: Some(
                "{\"discriminator\":{\"description\":\"The caller-declared semantic MIMI update kind. The decoded opaque payload MUST carry the same kind before a branch is admitted.\",\"request_path\":\"/update/kind\"},\"effect_branches\":[{\"effect\":{\"event_kinds\":[\"ak.mimi.room_binding\"],\"event_submission_path\":\"/room_binding_event\",\"kind\":\"event_log\"},\"equals\":\"ak.mimi.room_binding\"},{\"effect\":{\"kind\":\"none\",\"rationale\":\"receipt_only_mimi_room_update\"},\"otherwise\":true}]}",
            ),
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMlsClaimFinalityReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mls/claim-finality/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/mls_claim_finality_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/mls_claim_finality_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMlsGroupStateMaterialReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mls/group-state-material/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/MlsGroupStateMaterialRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/MlsGroupStateMaterialResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMlsJoinFinalityReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mls/join-finality/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/mls_join_finality_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/mls_join_finality_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMlsRecoveryScopeCommandReconcileV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mls/recovery-scopes/reconcile",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_source",
        ),
        response_schema_ref: Some(
            "schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "No Arkret Event or StreamCommit is admitted. Persist the native per-episode fence, exact intent, original source, private proof and current-authorized replay state atomically; no membership or secret is created.",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMlsRemovalTargetReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mls/removal-targets/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerMlsRosterAuthorityReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/mls/roster-authority/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_roster_authority_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/roster_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerRealmActorMaterialReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/peer/realm-actors/material/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(4194304),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/realm-actor-material.schema.json#/$defs/peer_realm_actor_material_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-actor-material.schema.json#/$defs/realm_actor_material_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("Read-only authorized exact material."),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerRealmAuthorityCommandHandoffV1,
        http_method: "POST",
        http_path: "/_arkret/peer/realm-authority/handoff",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/realm_authority_handoff_request_body",
        ),
        response_schema_ref: Some("schemas/realm-authority-handoff.schema.json"),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "installs_only_the_verified_governance_generation_snapshot_and_private_stream_heads",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerRealmJoinReadBootstrapV1,
        http_method: "POST",
        http_path: "/_arkret/peer/realm-joins/bootstrap",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/peer_bootstrap_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/peer_bootstrap_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerRealmJoinReadPreviewV1,
        http_method: "POST",
        http_path: "/_arkret/peer/realm-joins/preview",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/peer_preview_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/peer_preview_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::PeerSignalCommandRelayV1,
        http_method: "POST",
        http_path: "/_arkret/peer/signals/relay",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(1048576),
        success_shape_kind: "empty_response",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some("schemas/signal-relay.schema.json"),
        response_schema_ref: None,
        uncertain_outcome: Some("{\"strategy\":\"drop_unconfirmed\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("ephemeral_signal_must_not_be_durable_event"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityDidOperationCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/did-operations",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DidOperationSubmitRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DidOperationSubmitResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityDocumentReadResolveV1,
        http_method: "GET",
        http_path: "/_arkret/root/identity/documents/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/IdentityDocumentView",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityLogReadListV1,
        http_method: "GET",
        http_path: "/_arkret/root/identity/logs",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/IdentityLogListResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityOrganizationRegistrationCommandEnsureV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/organization-registrations/ensure",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationEnsureRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityOrganizationRegistrationCommandPrepareV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/organization-registrations/prepare",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationChallengeRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationChallenge",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.root.identity.organization_registration.command.prepare.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityOrganizationRegistrationCommandRevokeV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/organization-registrations/revoke",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationRevokeRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityOrganizationRegistrationResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/root/identity/organization-registrations/{organization_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityReadDescribeV1,
        http_method: "GET",
        http_path: "/_arkret/root/identity/describe",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "service_describe",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/service-describe.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/IdentityResolveRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/IdentityResolveResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityReceiptReadListV1,
        http_method: "GET",
        http_path: "/_arkret/root/identity/receipts",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/IdentityReceiptListResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityServiceRegistrationCommandEnsureV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/service-registrations/ensure",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationEnsureRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::RootIdentityServiceRegistrationReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/root/identity/service-registrations/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationResolveRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("read_only_service_registration_resolution"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAccountCurrentPrincipalResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/account/current-principal",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/identity-resolution.schema.json#/$defs/current_principal_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAccountReadViewerV1,
        http_method: "GET",
        http_path: "/_arkret/self/account/viewer",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/account-operations.schema.json#/$defs/account_view"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAccountStreamSubscribeV1,
        http_method: "POST",
        http_path: "/_arkret/self/account/subscribe",
        body_class: Some("streaming_ndjson"),
        max_canonical_body_bytes: None,
        success_shape_kind: "event_stream",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/account-subscribe-frame.schema.json#/$defs/account_subscribe_parameters",
        ),
        response_schema_ref: Some("schemas/account-subscribe-frame.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAccountDataEntryCommandDismissV1,
        http_method: "POST",
        http_path: "/_arkret/self/account-data/entries/dismiss",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "empty_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/account-data-operations.schema.json#/$defs/station_cas_entry_dismiss_request_body",
        ),
        response_schema_ref: None,
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAccountDataReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/account-data",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/account-data-operations.schema.json#/$defs/account_data_page",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAccountDataResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/account-data/{account_data_key}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/account-data-operations.schema.json#/$defs/account_data_entry",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfActorPrivateEventsCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/self/actor-private-events",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::Branched,
            target: None,
            rationale: None,
            branch_contract_json: Some(
                "{\"discriminator\":{\"description\":\"The kind of the submitted actor-private Event; each branch writes only that kind's registered private effect.\",\"request_path\":\"/kind\"},\"effect_branches\":[{\"effect\":{\"event_kind\":\"ak.account_data.set\",\"kind\":\"actor_private_event\",\"rationale\":\"state_transition: atomically replace a holder register value or its tombstone under the registered per-key CAS.\"},\"equals\":\"ak.account_data.set\"},{\"effect\":{\"event_kind\":\"ak.agent.action_reject\",\"kind\":\"actor_private_event\"},\"equals\":\"ak.agent.action_reject\"},{\"effect\":{\"event_kind\":\"ak.agent.action_request\",\"kind\":\"actor_private_event\"},\"equals\":\"ak.agent.action_request\"},{\"effect\":{\"event_kind\":\"ak.agent.participation.set\",\"kind\":\"actor_private_event\"},\"equals\":\"ak.agent.participation.set\"},{\"effect\":{\"event_kind\":\"ak.read_cursor.advance\",\"kind\":\"actor_private_event\",\"rationale\":\"monotonic_progress: accept the candidate and retain the deterministic winning cursor, including an accepted no-op.\"},\"equals\":\"ak.read_cursor.advance\"},{\"effect\":{\"event_kind\":\"ak.device.push_route\",\"kind\":\"actor_private_event\"},\"otherwise\":true}]}",
            ),
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfActorProfileReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/actor-profiles/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/actor-profile-operations.schema.json#/$defs/resolve_request_body",
        ),
        response_schema_ref: Some(
            "schemas/actor-profile-operations.schema.json#/$defs/resolve_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAgentActionRequestCommandSettleV1,
        http_method: "POST",
        http_path: "/_arkret/self/agent-action-requests/settle",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_action_request_settle_request_body",
        ),
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_action_request_decision",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "service_local_terminal_decision_under_the_original_request_event_lock_no_client_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAgentActionRequestReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/agent-action-requests",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_action_request_page",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAgentCommandProvisionV1,
        http_method: "POST",
        http_path: "/_arkret/self/agents",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_provision_request_body",
        ),
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_provision_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.agent.command.provision.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&[
                "ak.agent.provision",
                "ak.realm.create",
            ])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAgentParticipationResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/agents/{agent_id}/participation",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_participation_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAgentReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/agents",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/agent-operations.schema.json#/$defs/agent_page"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAgentResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/agents/{agent_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/agent-operations.schema.json#/$defs/agent_get_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAppletCommandInstallV1,
        http_method: "POST",
        http_path: "/_arkret/self/applets/install",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_install_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_install_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&[
                "ak.applet.registration",
                "ak.capability.grant",
            ])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAppletCommandRevokeV1,
        http_method: "POST",
        http_path: "/_arkret/self/applets/{applet_id}/revoke",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&[
                "ak.capability.revoke",
                "ak.member.state",
            ])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAppletConfigurationCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/self/applets/{applet_id}/configurations",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-configuration-operations.schema.json#/$defs/applet_configuration_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "Private bounded configuration intent, result and delivery state only; no Event, account, membership or business grant is implicitly accepted.",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAppletInstallReadPreviewV1,
        http_method: "POST",
        http_path: "/_arkret/self/applets/install/preview",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_install_prepare_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-install-authoring.schema.json#/$defs/install_prepare_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "No Event is admitted, but the Station atomically persists the branch-subject winner, exact unsigned payload, exact signed request, and superseded generations before returning",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAppletRevokeReadPreviewV1,
        http_method: "POST",
        http_path: "/_arkret/self/applets/{applet_id}/revoke/preview",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_preview_request_body",
        ),
        response_schema_ref: Some(
            "schemas/applet-install-operations.schema.json#/$defs/applet_revoke_preview_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("query_only_recomputed_revoke_plan_from_one_durable_current_snapshot"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfAuthzEffectiveGrantReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/authz/effective-grants/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/EffectiveGrantsRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/EffectiveGrantSnapshot",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfBlobCommandPresignV1,
        http_method: "POST",
        http_path: "/_arkret/self/blobs/presign",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/BlobPresignRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/BlobPresignResponseBody",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.blob.command.presign.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfBlobCommandUploadV1,
        http_method: "POST",
        http_path: "/_arkret/self/blobs/upload",
        body_class: Some("binary_stream"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/blob-operations.schema.json#/$defs/blob_upload_request_body",
        ),
        response_schema_ref: Some(
            "schemas/blob-operations.schema.json#/$defs/blob_upload_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfBlobResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/blobs/{blob_ref}",
        body_class: Some("binary_stream"),
        max_canonical_body_bytes: None,
        success_shape_kind: "binary_stream",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: None,
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfBlobResourceHeadV1,
        http_method: "HEAD",
        http_path: "/_arkret/self/blobs/{blob_ref}",
        body_class: Some("binary_stream"),
        max_canonical_body_bytes: None,
        success_shape_kind: "metadata_headers",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: None,
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCallIceConfigurationReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/calls/ice-configurations/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/media-operations.schema.json#/$defs/media_ice_configuration_request_body",
        ),
        response_schema_ref: Some("schemas/media-ice-configuration-response-body.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCallInvitationCommandSendV1,
        http_method: "POST",
        http_path: "/_arkret/self/calls/invitations",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(131072),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/call-invitation-operations.schema.json#/$defs/send_request_body",
        ),
        response_schema_ref: Some(
            "schemas/call-invitation-operations.schema.json#/$defs/send_response_body",
        ),
        uncertain_outcome: Some("{\"strategy\":\"drop_unconfirmed\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("ephemeral_invitation_is_not_a_consent_ledger_or_durable_participant"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCallMediaTokenExchangeIssueV1,
        http_method: "POST",
        http_path: "/_arkret/self/calls/media-tokens/issue",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeResponseBody",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.call.media_token.exchange.issue.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCommittedEventDeliveryStatusResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/committed-events/{event_id}/delivery-status",
        body_class: None,
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/EventDeliveryStatusResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCommittedEventReadScanV1,
        http_method: "POST",
        http_path: "/_arkret/self/streams/scan",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/stream_scan_request_body",
        ),
        response_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/stream_scan_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCommittedEventResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/committed-events/{event_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
        http_method: "POST",
        http_path: "/_arkret/self/committed-events/subscribe",
        body_class: Some("streaming_ndjson"),
        max_canonical_body_bytes: None,
        success_shape_kind: "event_stream",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/committed-event-subscribe-frame.schema.json#/$defs/events_subscribe_parameters",
        ),
        response_schema_ref: Some("schemas/committed-event-subscribe-frame.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfConsentCommandRequestV1,
        http_method: "POST",
        http_path: "/_arkret/self/consents/request",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/consent_request_request_body",
        ),
        response_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/consent_request_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.consent.command.request.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\",\"verification_operations\":[]}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfConsentReadCurrentV1,
        http_method: "POST",
        http_path: "/_arkret/self/consents/current",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/consent_current_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/consent-operations.schema.json#/$defs/self_consent_current_read_response_body",
        ),
        uncertain_outcome: Some("{\"strategy\":\"requery\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("holder_private_current_read_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfConsentReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/consents",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/consent-operations.schema.json#/$defs/consent_page"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactCommandRejectV1,
        http_method: "POST",
        http_path: "/_arkret/self/contacts/reject",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_reject_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_reject_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.contact.command.reject.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&["ak.contact.rejected"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactCommandRequestV1,
        http_method: "POST",
        http_path: "/_arkret/self/contacts/request",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_request_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_request_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.contact.command.request.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&["ak.contact.requested"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactCommandRespondV1,
        http_method: "POST",
        http_path: "/_arkret/self/contacts/respond",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_accept_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_respond_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.contact.command.respond.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&["ak.contact.accepted"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactCommandTombstoneV1,
        http_method: "POST",
        http_path: "/_arkret/self/contacts/tombstone",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_tombstone_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_tombstone_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.contact.command.tombstone.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&["ak.contact.tombstone"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactPrestateReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/contacts/prestate/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_prestate_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_prestate_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/contacts",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/contact-operations.schema.json#/$defs/contact_page"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfContactScopeCommandUpdateV1,
        http_method: "POST",
        http_path: "/_arkret/self/contacts/scope/update",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_scope_update_request_body",
        ),
        response_schema_ref: Some(
            "schemas/contact-operations.schema.json#/$defs/contact_scope_update_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.contact.scope.command.update.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&["ak.contact.scope.update"])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfCurrentStateReadExactV1,
        http_method: "POST",
        http_path: "/_arkret/self/current-state/exact",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/exact-current-state-read.schema.json#/$defs/exact_current_state_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("read_only_exact_current_projection_no_event_or_durable_mutation"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfDeviceMessagesCommandAckV1,
        http_method: "POST",
        http_path: "/_arkret/self/device-messages/ack",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesAcknowledgementRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesAcknowledgementResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfDeviceMessagesCommandSendV1,
        http_method: "POST",
        http_path: "/_arkret/self/device-messages",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesSendRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesSendResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfDeviceMessagesReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/device-messages",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/DeviceMessagesGetResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfDirectConversationReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/direct-conversations/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/direct-conversation-operations.schema.json#/$defs/direct_conversation_resolve_request_body",
        ),
        response_schema_ref: Some(
            "schemas/direct-conversation-operations.schema.json#/$defs/direct_conversation_resolve_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfEndpointReconfirmationCommandRegisterV1,
        http_method: "POST",
        http_path: "/_arkret/self/endpoint-reconfirmations/register",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_register_request_body",
        ),
        response_schema_ref: Some(
            "schemas/endpoint-auth-bundle.schema.json#/$defs/endpoint_reconfirmation_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.endpoint_reconfirmation.command.register.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_pending_reconfirmation_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfEventsCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/self/events",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body",
        ),
        response_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/self_submit_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::DynamicMany(&[
                "$request.event.kind",
                "$request.commit_event.kind",
                "$request.events[*].event.kind",
                "$request.event_submission.event.kind",
            ])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfIdentityResolutionAuditReadListV1,
        http_method: "POST",
        http_path: "/_arkret/self/identity/resolution-audits/list",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/identity-resolution.schema.json#/$defs/principal_resolution_audit_request_body",
        ),
        response_schema_ref: Some(
            "schemas/identity-resolution.schema.json#/$defs/principal_resolution_audit_evidence",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfInviteLocatorCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/self/invite-locators",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/principal-locator.schema.json#/$defs/invite_locator_issue_request_body",
        ),
        response_schema_ref: Some(
            "schemas/principal-locator.schema.json#/$defs/invite_locator_issue_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.invite_locator.command.issue.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfInviteLocatorCommandRevokeV1,
        http_method: "POST",
        http_path: "/_arkret/self/invite-locators/revoke",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/principal-locator.schema.json#/$defs/invite_locator_revoke_request_body",
        ),
        response_schema_ref: Some(
            "schemas/principal-locator.schema.json#/$defs/invite_locator_revoke_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfInviteLocatorReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/invite-locators",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/principal-locator.schema.json#/$defs/invite_locator_list_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfInviteReceivePolicyResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/invite-receive-policy",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/invite-receive-policy.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfInviteReceivePolicyResourceReplaceV1,
        http_method: "PUT",
        http_path: "/_arkret/self/invite-receive-policy",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some("schemas/invite-receive-policy.schema.json"),
        response_schema_ref: Some(
            "schemas/invite-receive-policy.schema.json#/$defs/replace_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfInvitesCommandDispatchV1,
        http_method: "POST",
        http_path: "/_arkret/self/invites/dispatch",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/invite-delivery-request.schema.json#/$defs/self_invite_dispatch_request_body",
        ),
        response_schema_ref: Some(
            "schemas/invite-delivery-request.schema.json#/$defs/invite_delivery_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "persists_a_byte_identical_service_local_peer_relay_outbox_without_authoring_an_event",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysBackupCommandEraseV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/backups/{backup_id}/erase",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "empty_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_delete_request_body",
        ),
        response_schema_ref: None,
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysBackupCommandUnlockV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/backups/{backup_id}/unlock",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_unlock_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysBackupDeleteChallengeCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/backups/{backup_id}/delete-challenges",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_issue_delete_challenge_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_delete_challenge",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysBackupReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/keys/backups",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_list_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysBackupResourceReplaceV1,
        http_method: "PUT",
        http_path: "/_arkret/self/keys/backups/{backup_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some("schemas/key-backup.schema.json#/$defs/upload"),
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_replace_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysBackupUnlockChallengeCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/backups/{backup_id}/unlock-challenges",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_backups_issue_unlock_challenge_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/keypackage-claims/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_query_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/keypackage-disposals/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackage_disposal_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackage_disposal_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/keypackages/claim",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_claim_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.keys.keypackages.command.claim.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysKeypackagesCommandConsumeV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/keypackages/consume",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/recipient_mls_durable_receipt",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_consume_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.keys.keypackages.command.consume.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysKeypackagesCommandRevokeV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/keypackages/revoke",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_revoke_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_revoke_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.keys.keypackages.command.revoke.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/keypackages/upload",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_upload_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/keypackages_upload_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.keys.keypackages.command.upload.v1\",\"requires_fresh_request_identity\":true,\"strategy\":\"reissue_material\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfKeysReadLookupV1,
        http_method: "POST",
        http_path: "/_arkret/self/keys/lookup",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_query_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keys-operations.schema.json#/$defs/keys_query_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMediaServiceBindingReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/media-service-bindings/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/media-service-binding-operations.schema.json#/$defs/media_service_binding_request_body",
        ),
        response_schema_ref: Some(
            "schemas/media-service-binding-operations.schema.json#/$defs/media_service_binding_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMlsContentRecoveryResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/mls/content-recoveries/{authorization_event_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/content-encryption.schema.json#/$defs/recovery_preparation",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMlsGroupStateMaterialReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/mls/group-state-material/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_member_group_state_material_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/MlsGroupStateMaterialResponseBody",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMlsJoinReceiptCommandIssueV1,
        http_method: "POST",
        http_path: "/_arkret/self/mls/join-receipts/issue",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("object_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/mls_join_receipt_issue_request_body",
        ),
        response_schema_ref: Some(
            "schemas/keypackage-operations.schema.json#/$defs/mls_join_receipt_issue_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.mls.join_receipt.command.issue.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMlsRecoveryScopeCommandReconcileV1,
        http_method: "POST",
        http_path: "/_arkret/self/mls/recovery-scopes/reconcile",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_request_body",
        ),
        response_schema_ref: Some(
            "schemas/content-encryption.schema.json#/$defs/recovery_scope_cleanup_self_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "No Arkret Event or StreamCommit is admitted. Persist the native per-episode fence, exact intent, original source, private proof and current-authorized replay state atomically; no membership or secret is created.",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMlsRemovalTargetReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/mls/removal-targets/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_removal_targets_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfMlsRosterAuthorityReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/mls/roster-authority/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/mls_member_roster_authority_read_request_body",
        ),
        response_schema_ref: Some(
            "schemas/mls-roster-authority.schema.json#/$defs/self_roster_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfReadCursorReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/read-cursors",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/read-cursor-operations.schema.json#/$defs/read_cursor_page",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmActorMaterialReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/realm-actors/material/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(4194304),
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/realm-actor-material.schema.json#/$defs/realm_actor_material_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-actor-material.schema.json#/$defs/realm_actor_material_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("Read-only authorized exact material."),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmJoinCommandPrepareV1,
        http_method: "POST",
        http_path: "/_arkret/self/realm-joins/prepare",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/self_prepare_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/self_prepare_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some(
                "stores_bounded_verified_join_intake_state_but_does_not_commit_an_event_or_membership",
            ),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmJoinReadPreviewV1,
        http_method: "POST",
        http_path: "/_arkret/self/realm-joins/preview",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/self_preview_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-join-intake.schema.json#/$defs/self_preview_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmLinkReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/realms/{realm_id}/links",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/realm-link-operations.schema.json#/$defs/realm_link_page",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmOrganizationReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/realms/{realm_id}/organizations",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/realm-organization-operations.schema.json#/$defs/realm_organization_relationship_page",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmStateSnapshotHeadReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/realm-state-snapshots/head/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/authority-commit-operations.schema.json#/$defs/snapshot_head_request_body",
        ),
        response_schema_ref: Some(
            "schemas/realm-state-snapshot.schema.json#/$defs/self_snapshot_first_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmStateSnapshotResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/realm-state-snapshots/{snapshot_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/realm-state-snapshot.schema.json#/$defs/self_snapshot_read_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRealmStreamReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/realms/{realm_id}/streams",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/realm-read-operations.schema.json#/$defs/realm_stream_page",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRecoveryPolicyResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/recovery-policy",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/recovery-policy.schema.json#/$defs/recovery_policy_status_view",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRecoverySessionCommandCreateV1,
        http_method: "POST",
        http_path: "/_arkret/self/recovery-sessions",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("request_id"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/recovery-session.schema.json#/$defs/recovery_session_create_request_body",
        ),
        response_schema_ref: Some(
            "schemas/recovery-session.schema.json#/$defs/recovery_session_state",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.recovery_session.command.create.v1\",\"requires_same_request_identity_and_canonical_intent\":true,\"strategy\":\"replay_same_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRecoverySessionProofCommandSubmitV1,
        http_method: "POST",
        http_path: "/_arkret/self/recovery-sessions/{recovery_session_id}/proofs",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/recovery-session.schema.json#/$defs/recovery_session_proof_submit_request_body",
        ),
        response_schema_ref: Some(
            "schemas/recovery-session.schema.json#/$defs/recovery_session_proof_submit_response_body",
        ),
        uncertain_outcome: Some(
            "{\"operation_id\":\"ak.self.recovery_session.resource.get.v1\",\"strategy\":\"query_operation\"}",
        ),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfRecoverySessionResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/recovery-sessions/{recovery_session_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some(
            "schemas/recovery-session.schema.json#/$defs/recovery_session_state",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSecurityTransactionCommandContinueV1,
        http_method: "POST",
        http_path: "/_arkret/self/security-transactions/{transaction_id}/continue",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("canonical_hash"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/security-transaction.schema.json#/$defs/security_transaction_continue_request_body",
        ),
        response_schema_ref: Some("schemas/security-transaction.schema.json"),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSecurityTransactionCommandCreateV1,
        http_method: "POST",
        http_path: "/_arkret/self/security-transactions",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: Some("protocol_sequence"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/security-transaction.schema.json#/$defs/security_transaction_create_request_body",
        ),
        response_schema_ref: Some(
            "schemas/security-transaction.schema.json#/$defs/security_transaction_create_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("service_local_material_identity_log_queue_or_external_effect_only"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSecurityTransactionResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/security-transactions/{transaction_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "schema_resource",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/security-transaction.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSidecarCommandEnsureV1,
        http_method: "POST",
        http_path: "/_arkret/self/sidecars/ensure",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("idempotency_key"),
        retry_safe: Some(true),
        request_schema_ref: Some(
            "schemas/principal-operations.schema.json#/$defs/sidecar_ensure_request_body",
        ),
        response_schema_ref: Some(
            "schemas/principal-operations.schema.json#/$defs/sidecar_ensure_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::EventLog,
            target: Some(DurableEventTarget::Static(&[
                "ak.realm.create",
                "ak.strand.create",
            ])),
            rationale: None,
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSidecarReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/sidecars",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/agent-operations.schema.json#/$defs/sidecar_page"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSidecarResourceGetV1,
        http_method: "GET",
        http_path: "/_arkret/self/sidecars/{realm_id}",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/agent-operations.schema.json#/$defs/sidecar_view"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSignalCommandSendV1,
        http_method: "POST",
        http_path: "/_arkret/self/signals",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(1048576),
        success_shape_kind: "typed_response",
        idempotency_mechanism: Some("none"),
        retry_safe: Some(false),
        request_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/SignalBatchSubmitRequestBody",
        ),
        response_schema_ref: Some(
            "schemas/service-operation-dtos.schema.json#/$defs/SignalBatchSubmitResponseBody",
        ),
        uncertain_outcome: Some("{\"strategy\":\"drop_unconfirmed\"}"),
        durable_effect: Some(DurableEffectDescriptor {
            kind: DurableEffectKind::None,
            target: None,
            rationale: Some("ephemeral_signal_must_not_be_durable_event"),
            branch_contract_json: None,
        }),
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSignalStreamSubscribeV1,
        http_method: "GET",
        http_path: "/_arkret/self/signals/subscribe",
        body_class: Some("streaming_ndjson"),
        max_canonical_body_bytes: None,
        success_shape_kind: "event_stream",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/signal-stream-frame.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSignerKeysReadResolveV1,
        http_method: "POST",
        http_path: "/_arkret/self/signer-keys/resolve",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: Some(65536),
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: Some(
            "schemas/signer-key-operations.schema.json#/$defs/query_request_body",
        ),
        response_schema_ref: Some(
            "schemas/signer-key-operations.schema.json#/$defs/query_response_body",
        ),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfSpaceReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/realms/{realm_id}/spaces",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/service-operation-dtos.schema.json#/$defs/SpacePage"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::SelfStrandReadListV1,
        http_method: "GET",
        http_path: "/_arkret/self/realms/{realm_id}/strands",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "typed_response",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/service-operation-dtos.schema.json#/$defs/StrandPage"),
        uncertain_outcome: None,
        durable_effect: None,
    },
    ServiceOperationDescriptor {
        id: ServiceOperationId::ServerReadDescribeV1,
        http_method: "GET",
        http_path: "/_arkret/describe",
        body_class: Some("non_streaming_json"),
        max_canonical_body_bytes: None,
        success_shape_kind: "service_describe",
        idempotency_mechanism: None,
        retry_safe: None,
        request_schema_ref: None,
        response_schema_ref: Some("schemas/service-describe.schema.json"),
        uncertain_outcome: None,
        durable_effect: None,
    },
];

fn http_path_template_matches(template: &str, path: &str) -> bool {
    let mut template_segments = template.split('/');
    let mut path_segments = path.split('/');
    loop {
        match (template_segments.next(), path_segments.next()) {
            (None, None) => return true,
            (Some(expected), Some(actual)) => {
                let placeholder =
                    expected.starts_with('{') && expected.ends_with('}') && expected.len() > 2;
                if (placeholder && actual.is_empty()) || (!placeholder && expected != actual) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}
impl ServiceOperationId {
    pub fn wait_for_carrier(self, binding: &str) -> Option<(&'static str, &'static str)> {
        match (self, binding) {
            (Self::SelfAccountStreamSubscribeV1, "http_json") => {
                Some(("header", "X-Arkret-Wait-For"))
            }
            (Self::SelfAccountStreamSubscribeV1, "websocket") => {
                Some(("channel_open_parameters", "wait_for"))
            }
            (Self::SelfBlobResourceGetV1, "http_json") => Some(("header", "X-Arkret-Wait-For")),
            (Self::SelfBlobResourceHeadV1, "http_json") => Some(("header", "X-Arkret-Wait-For")),
            _ => None,
        }
    }
}
