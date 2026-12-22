// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/proof-context-registry.json
// Input: registry/exporter-label-registry.json
// Input: registry/digest-suite-registry.json
// Input: registry/signature-alg-registry.json
// Input: registry/hpke-suite-registry.json
// Input: registry/mls-ciphersuite-registry.json
// Input: registry/mls-extension-registry.json
// Input: registry/aead-profile-registry.json
// Entries: proof_contexts=31, exporter_labels=10, digest_suites=3, signature_algorithms=4,
// hpke_suites=4, mls_ciphersuites=4, mls_extensions=2, domain_separations=89, aead_profiles=2

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum ProofContextId {
    AccountErasureRecoverProofV1,
    AccountStatusRecordProofV1,
    AccountStatusReplicationReceiptProofV1,
    AccountabilityGrantProofV1,
    AgentActionRequestAttestationV1,
    AgentRuntimeKeyClaimProofV1,
    AgentSessionRefreshProofV1,
    AppletPackageProofV1,
    EventProofV1,
    ExtensionManifestProofV1,
    HandleClaimProofV1,
    HandleClaimRevocationV1,
    HandleClaimStatusV1,
    IdentityReceiptProofV1,
    JoinGateProofV1,
    KeyBackupDeleteProofV1,
    MimiContentMappingReceiptProofV1,
    MimiProviderDirectoryProofV1,
    MimiRequestConsentRequestProofV1,
    MimiUpdateConsentRequestProofV1,
    OrganizationRegistrationControlProofV1,
    OrganizationRegistrationReceiptProofV1,
    PrincipalLocatorProofV1,
    PrincipalResolutionProjectionAttestationProofV1,
    PushRegistrationInstallationReceiptProofV1,
    RealmInviteLinkAcceptProofV1,
    RealmInviteLinkPreviewProofV1,
    RegistrationDidEvidenceControlProofV1,
    ServiceRegistrationReceiptProofV1,
    SessionGrantAcceptedDevicePossessionProofV1,
    SignalProofV1,
}

impl ProofContextId {
    pub const ALL: &'static [Self] = &[
        Self::AccountErasureRecoverProofV1,
        Self::AccountStatusRecordProofV1,
        Self::AccountStatusReplicationReceiptProofV1,
        Self::AccountabilityGrantProofV1,
        Self::AgentActionRequestAttestationV1,
        Self::AgentRuntimeKeyClaimProofV1,
        Self::AgentSessionRefreshProofV1,
        Self::AppletPackageProofV1,
        Self::EventProofV1,
        Self::ExtensionManifestProofV1,
        Self::HandleClaimProofV1,
        Self::HandleClaimRevocationV1,
        Self::HandleClaimStatusV1,
        Self::IdentityReceiptProofV1,
        Self::JoinGateProofV1,
        Self::KeyBackupDeleteProofV1,
        Self::MimiContentMappingReceiptProofV1,
        Self::MimiProviderDirectoryProofV1,
        Self::MimiRequestConsentRequestProofV1,
        Self::MimiUpdateConsentRequestProofV1,
        Self::OrganizationRegistrationControlProofV1,
        Self::OrganizationRegistrationReceiptProofV1,
        Self::PrincipalLocatorProofV1,
        Self::PrincipalResolutionProjectionAttestationProofV1,
        Self::PushRegistrationInstallationReceiptProofV1,
        Self::RealmInviteLinkAcceptProofV1,
        Self::RealmInviteLinkPreviewProofV1,
        Self::RegistrationDidEvidenceControlProofV1,
        Self::ServiceRegistrationReceiptProofV1,
        Self::SessionGrantAcceptedDevicePossessionProofV1,
        Self::SignalProofV1,
    ];

    pub const ACCOUNT_ERASURE_RECOVER_PROOF_V1: &'static str =
        "ak.account_erasure_recover_proof.v1";
    pub const ACCOUNT_STATUS_RECORD_PROOF_V1: &'static str = "ak.account_status_record_proof.v1";
    pub const ACCOUNT_STATUS_REPLICATION_RECEIPT_PROOF_V1: &'static str =
        "ak.account_status_replication_receipt_proof.v1";
    pub const ACCOUNTABILITY_GRANT_PROOF_V1: &'static str = "ak.accountability_grant_proof.v1";
    pub const AGENT_ACTION_REQUEST_ATTESTATION_V1: &'static str =
        "ak.agent_action_request_attestation.v1";
    pub const AGENT_RUNTIME_KEY_CLAIM_PROOF_V1: &'static str =
        "ak.agent_runtime_key_claim_proof.v1";
    pub const AGENT_SESSION_REFRESH_PROOF_V1: &'static str = "ak.agent_session_refresh_proof.v1";
    pub const APPLET_PACKAGE_PROOF_V1: &'static str = "ak.applet_package_proof.v1";
    pub const EVENT_PROOF_V1: &'static str = "ak.event_proof.v1";
    pub const EXTENSION_MANIFEST_PROOF_V1: &'static str = "ak.extension_manifest_proof.v1";
    pub const HANDLE_CLAIM_PROOF_V1: &'static str = "ak.handle_claim_proof.v1";
    pub const HANDLE_CLAIM_REVOCATION_V1: &'static str = "ak.handle_claim_revocation.v1";
    pub const HANDLE_CLAIM_STATUS_V1: &'static str = "ak.handle_claim_status.v1";
    pub const IDENTITY_RECEIPT_PROOF_V1: &'static str = "ak.identity_receipt_proof.v1";
    pub const JOIN_GATE_PROOF_V1: &'static str = "ak.join_gate_proof.v1";
    pub const KEY_BACKUP_DELETE_PROOF_V1: &'static str = "ak.key_backup_delete_proof.v1";
    pub const MIMI_CONTENT_MAPPING_RECEIPT_PROOF_V1: &'static str =
        "ak.mimi_content_mapping_receipt_proof.v1";
    pub const MIMI_PROVIDER_DIRECTORY_PROOF_V1: &'static str =
        "ak.mimi_provider_directory_proof.v1";
    pub const MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1: &'static str =
        "ak.mimi_request_consent_request_proof.v1";
    pub const MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1: &'static str =
        "ak.mimi_update_consent_request_proof.v1";
    pub const ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1: &'static str =
        "ak.organization_registration_control_proof.v1";
    pub const ORGANIZATION_REGISTRATION_RECEIPT_PROOF_V1: &'static str =
        "ak.organization_registration_receipt_proof.v1";
    pub const PRINCIPAL_LOCATOR_PROOF_V1: &'static str = "ak.principal_locator_proof.v1";
    pub const PRINCIPAL_RESOLUTION_PROJECTION_ATTESTATION_PROOF_V1: &'static str =
        "ak.principal_resolution_projection_attestation_proof.v1";
    pub const PUSH_REGISTRATION_INSTALLATION_RECEIPT_PROOF_V1: &'static str =
        "ak.push_registration_installation_receipt_proof.v1";
    pub const REALM_INVITE_LINK_ACCEPT_PROOF_V1: &'static str =
        "ak.realm_invite_link.accept_proof.v1";
    pub const REALM_INVITE_LINK_PREVIEW_PROOF_V1: &'static str =
        "ak.realm_invite_link.preview_proof.v1";
    pub const REGISTRATION_DID_EVIDENCE_CONTROL_PROOF_V1: &'static str =
        "ak.registration_did_evidence_control_proof.v1";
    pub const SERVICE_REGISTRATION_RECEIPT_PROOF_V1: &'static str =
        "ak.service_registration_receipt_proof.v1";
    pub const SESSION_GRANT_ACCEPTED_DEVICE_POSSESSION_PROOF_V1: &'static str =
        "ak.session_grant_accepted_device_possession_proof.v1";
    pub const SIGNAL_PROOF_V1: &'static str = "ak.signal_proof.v1";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountErasureRecoverProofV1 => Self::ACCOUNT_ERASURE_RECOVER_PROOF_V1,
            Self::AccountStatusRecordProofV1 => Self::ACCOUNT_STATUS_RECORD_PROOF_V1,
            Self::AccountStatusReplicationReceiptProofV1 => {
                Self::ACCOUNT_STATUS_REPLICATION_RECEIPT_PROOF_V1
            }
            Self::AccountabilityGrantProofV1 => Self::ACCOUNTABILITY_GRANT_PROOF_V1,
            Self::AgentActionRequestAttestationV1 => Self::AGENT_ACTION_REQUEST_ATTESTATION_V1,
            Self::AgentRuntimeKeyClaimProofV1 => Self::AGENT_RUNTIME_KEY_CLAIM_PROOF_V1,
            Self::AgentSessionRefreshProofV1 => Self::AGENT_SESSION_REFRESH_PROOF_V1,
            Self::AppletPackageProofV1 => Self::APPLET_PACKAGE_PROOF_V1,
            Self::EventProofV1 => Self::EVENT_PROOF_V1,
            Self::ExtensionManifestProofV1 => Self::EXTENSION_MANIFEST_PROOF_V1,
            Self::HandleClaimProofV1 => Self::HANDLE_CLAIM_PROOF_V1,
            Self::HandleClaimRevocationV1 => Self::HANDLE_CLAIM_REVOCATION_V1,
            Self::HandleClaimStatusV1 => Self::HANDLE_CLAIM_STATUS_V1,
            Self::IdentityReceiptProofV1 => Self::IDENTITY_RECEIPT_PROOF_V1,
            Self::JoinGateProofV1 => Self::JOIN_GATE_PROOF_V1,
            Self::KeyBackupDeleteProofV1 => Self::KEY_BACKUP_DELETE_PROOF_V1,
            Self::MimiContentMappingReceiptProofV1 => Self::MIMI_CONTENT_MAPPING_RECEIPT_PROOF_V1,
            Self::MimiProviderDirectoryProofV1 => Self::MIMI_PROVIDER_DIRECTORY_PROOF_V1,
            Self::MimiRequestConsentRequestProofV1 => Self::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1,
            Self::MimiUpdateConsentRequestProofV1 => Self::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1,
            Self::OrganizationRegistrationControlProofV1 => {
                Self::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1
            }
            Self::OrganizationRegistrationReceiptProofV1 => {
                Self::ORGANIZATION_REGISTRATION_RECEIPT_PROOF_V1
            }
            Self::PrincipalLocatorProofV1 => Self::PRINCIPAL_LOCATOR_PROOF_V1,
            Self::PrincipalResolutionProjectionAttestationProofV1 => {
                Self::PRINCIPAL_RESOLUTION_PROJECTION_ATTESTATION_PROOF_V1
            }
            Self::PushRegistrationInstallationReceiptProofV1 => {
                Self::PUSH_REGISTRATION_INSTALLATION_RECEIPT_PROOF_V1
            }
            Self::RealmInviteLinkAcceptProofV1 => Self::REALM_INVITE_LINK_ACCEPT_PROOF_V1,
            Self::RealmInviteLinkPreviewProofV1 => Self::REALM_INVITE_LINK_PREVIEW_PROOF_V1,
            Self::RegistrationDidEvidenceControlProofV1 => {
                Self::REGISTRATION_DID_EVIDENCE_CONTROL_PROOF_V1
            }
            Self::ServiceRegistrationReceiptProofV1 => Self::SERVICE_REGISTRATION_RECEIPT_PROOF_V1,
            Self::SessionGrantAcceptedDevicePossessionProofV1 => {
                Self::SESSION_GRANT_ACCEPTED_DEVICE_POSSESSION_PROOF_V1
            }
            Self::SignalProofV1 => Self::SIGNAL_PROOF_V1,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::ACCOUNT_ERASURE_RECOVER_PROOF_V1 => Some(Self::AccountErasureRecoverProofV1),
            Self::ACCOUNT_STATUS_RECORD_PROOF_V1 => Some(Self::AccountStatusRecordProofV1),
            Self::ACCOUNT_STATUS_REPLICATION_RECEIPT_PROOF_V1 => {
                Some(Self::AccountStatusReplicationReceiptProofV1)
            }
            Self::ACCOUNTABILITY_GRANT_PROOF_V1 => Some(Self::AccountabilityGrantProofV1),
            Self::AGENT_ACTION_REQUEST_ATTESTATION_V1 => {
                Some(Self::AgentActionRequestAttestationV1)
            }
            Self::AGENT_RUNTIME_KEY_CLAIM_PROOF_V1 => Some(Self::AgentRuntimeKeyClaimProofV1),
            Self::AGENT_SESSION_REFRESH_PROOF_V1 => Some(Self::AgentSessionRefreshProofV1),
            Self::APPLET_PACKAGE_PROOF_V1 => Some(Self::AppletPackageProofV1),
            Self::EVENT_PROOF_V1 => Some(Self::EventProofV1),
            Self::EXTENSION_MANIFEST_PROOF_V1 => Some(Self::ExtensionManifestProofV1),
            Self::HANDLE_CLAIM_PROOF_V1 => Some(Self::HandleClaimProofV1),
            Self::HANDLE_CLAIM_REVOCATION_V1 => Some(Self::HandleClaimRevocationV1),
            Self::HANDLE_CLAIM_STATUS_V1 => Some(Self::HandleClaimStatusV1),
            Self::IDENTITY_RECEIPT_PROOF_V1 => Some(Self::IdentityReceiptProofV1),
            Self::JOIN_GATE_PROOF_V1 => Some(Self::JoinGateProofV1),
            Self::KEY_BACKUP_DELETE_PROOF_V1 => Some(Self::KeyBackupDeleteProofV1),
            Self::MIMI_CONTENT_MAPPING_RECEIPT_PROOF_V1 => {
                Some(Self::MimiContentMappingReceiptProofV1)
            }
            Self::MIMI_PROVIDER_DIRECTORY_PROOF_V1 => Some(Self::MimiProviderDirectoryProofV1),
            Self::MIMI_REQUEST_CONSENT_REQUEST_PROOF_V1 => {
                Some(Self::MimiRequestConsentRequestProofV1)
            }
            Self::MIMI_UPDATE_CONSENT_REQUEST_PROOF_V1 => {
                Some(Self::MimiUpdateConsentRequestProofV1)
            }
            Self::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1 => {
                Some(Self::OrganizationRegistrationControlProofV1)
            }
            Self::ORGANIZATION_REGISTRATION_RECEIPT_PROOF_V1 => {
                Some(Self::OrganizationRegistrationReceiptProofV1)
            }
            Self::PRINCIPAL_LOCATOR_PROOF_V1 => Some(Self::PrincipalLocatorProofV1),
            Self::PRINCIPAL_RESOLUTION_PROJECTION_ATTESTATION_PROOF_V1 => {
                Some(Self::PrincipalResolutionProjectionAttestationProofV1)
            }
            Self::PUSH_REGISTRATION_INSTALLATION_RECEIPT_PROOF_V1 => {
                Some(Self::PushRegistrationInstallationReceiptProofV1)
            }
            Self::REALM_INVITE_LINK_ACCEPT_PROOF_V1 => Some(Self::RealmInviteLinkAcceptProofV1),
            Self::REALM_INVITE_LINK_PREVIEW_PROOF_V1 => Some(Self::RealmInviteLinkPreviewProofV1),
            Self::REGISTRATION_DID_EVIDENCE_CONTROL_PROOF_V1 => {
                Some(Self::RegistrationDidEvidenceControlProofV1)
            }
            Self::SERVICE_REGISTRATION_RECEIPT_PROOF_V1 => {
                Some(Self::ServiceRegistrationReceiptProofV1)
            }
            Self::SESSION_GRANT_ACCEPTED_DEVICE_POSSESSION_PROOF_V1 => {
                Some(Self::SessionGrantAcceptedDevicePossessionProofV1)
            }
            Self::SIGNAL_PROOF_V1 => Some(Self::SignalProofV1),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum DomainSeparationId {
    AccountRegistrationControlProofV1,
    AccountabilityScopeSetV1,
    AgentBirthAnchorBindingV1,
    AgentAuthorityStateEvidenceV1,
    AgentRequestedScopeDisclosureProofV1,
    AgentSessionGrantRequestSignatureV1,
    AppletConfigurationOutcomeV1,
    AppletManagedActorAuthoringRequestProofV1,
    ApprovalSignatureV1,
    CallInvitationAdmissionV1,
    CallInvitationV1,
    CallVoluntaryJoinV1,
    CompletionAttestationSignatureV1,
    ConsentCurrentReadV1,
    ContactComparisonPeerV1,
    ContactComparisonReaderV1,
    ContactContactCurrentProofV1,
    ContactContactLineageV1,
    ContactGlareConcurrencyAttestationV1,
    ContactGlareUnconsumedSlotV1,
    ContactIntroductionApproverV1,
    ContactIntroductionCandidateV1,
    ContactNoOutgoingSlotV1,
    ContactNormalResponseAcceptanceReceiptV1,
    ContactRejectAcceptanceReceiptV1,
    ContactRequestAcceptanceReceiptV1,
    ControllerAccountGateV1,
    DeviceAuthorizeAcceptedDevicePossessionProofV1,
    DeviceAuthorizePossessionProofV1,
    DeviceAuthorizeRealmActorPossessionProofV1,
    DeviceAuthorizeRecoveryPossessionProofV1,
    EndpointAuthAccountGenerationCertV1,
    EndpointAuthCapabilityCandidatePopV1,
    EndpointAuthEndpointCapabilityCertV1,
    EndpointAuthGenerationAnchorPopV1,
    EndpointAuthReconfirmationHolderV1,
    EndpointAuthRecoveryPolicyCertV1,
    EndpointAuthRecoveryPolicyRepublicationDeviceApprovalV1,
    EndpointLivenessAttestationV1,
    HttpMessageSignatureV1,
    IdentityInlineRecoveryProofV1,
    IdentityRecoveryDevicePossessionV1,
    IdentityRecoveryPolicySignatureV1,
    IdentityRecoveryProofV1,
    IdentityRecoveryReceiptSignatureV1,
    IdentityCreationControlProofV1,
    KeyBackupActiveSeriesSignatureV1,
    KeyBackupSignatureV1,
    KeyBackupUnlockProofSignatureV1,
    KeyTransparencyLeafV1,
    KeyTransparencyLogHeadV1,
    KeypackageClaimTerminalReceiptV1,
    KeypackageConsumeReceiptV1,
    KeypackagePeerClaimAuthorizationV1,
    KeypackagePeerClaimReceiptV1,
    KeypackageClaimAttestationV1,
    MediaBackendTokenV1,
    MediaParticipantBindingV1,
    MediaSfuAnswerV1,
    MlsRecipientDurableReceiptV1,
    MlsClaimFinalityV1,
    MlsJoinAdmissionReceiptV1,
    MlsJoinClaimTerminalReceiptV1,
    MlsJoinCommitmentV1,
    MlsJoinDeviceCheckV1,
    MlsJoinReservationV1,
    MlsLeafAllocationV1,
    MlsRosterAuthorityManifestV1,
    MlsWelcomeDeliverySignatureV1,
    PeerContactControlReceiptV1,
    PeerContactMirrorReceiptV1,
    ProjectHeadFreshnessSignatureV1,
    RealmOrganizationStatementV1,
    RealmActorContentBackupAdmissionSignatureV1,
    RealmActorContentBackupConfirmationSignatureV1,
    RealmActorContentBackupOfferSignatureV1,
    RealmActorControlAcceptanceSignatureV1,
    RealmActorCreationSignatureV1,
    RealmActorManagerAcceptanceSignatureV1,
    RealmActorMaterialSignatureV1,
    RealmActorRecoveryAcceptanceSignatureV1,
    RealmAuthorityCurrentAssertionSignatureV1,
    RealmAuthorityHandoffNewAcceptanceSignatureV1,
    RealmAuthorityHandoffOldSignatureV1,
    RealmOwnerTransferAcceptanceSignatureV1,
    RealmSnapshotSignatureV1,
    RecoveryPolicyApprovalSignatureV1,
    SecurityRotationAaApprovalV1,
    StreamCommitSignatureV1,
}

impl DomainSeparationId {
    pub const ALL: &'static [Self] = &[
        Self::AccountRegistrationControlProofV1,
        Self::AccountabilityScopeSetV1,
        Self::AgentBirthAnchorBindingV1,
        Self::AgentAuthorityStateEvidenceV1,
        Self::AgentRequestedScopeDisclosureProofV1,
        Self::AgentSessionGrantRequestSignatureV1,
        Self::AppletConfigurationOutcomeV1,
        Self::AppletManagedActorAuthoringRequestProofV1,
        Self::ApprovalSignatureV1,
        Self::CallInvitationAdmissionV1,
        Self::CallInvitationV1,
        Self::CallVoluntaryJoinV1,
        Self::CompletionAttestationSignatureV1,
        Self::ConsentCurrentReadV1,
        Self::ContactComparisonPeerV1,
        Self::ContactComparisonReaderV1,
        Self::ContactContactCurrentProofV1,
        Self::ContactContactLineageV1,
        Self::ContactGlareConcurrencyAttestationV1,
        Self::ContactGlareUnconsumedSlotV1,
        Self::ContactIntroductionApproverV1,
        Self::ContactIntroductionCandidateV1,
        Self::ContactNoOutgoingSlotV1,
        Self::ContactNormalResponseAcceptanceReceiptV1,
        Self::ContactRejectAcceptanceReceiptV1,
        Self::ContactRequestAcceptanceReceiptV1,
        Self::ControllerAccountGateV1,
        Self::DeviceAuthorizeAcceptedDevicePossessionProofV1,
        Self::DeviceAuthorizePossessionProofV1,
        Self::DeviceAuthorizeRealmActorPossessionProofV1,
        Self::DeviceAuthorizeRecoveryPossessionProofV1,
        Self::EndpointAuthAccountGenerationCertV1,
        Self::EndpointAuthCapabilityCandidatePopV1,
        Self::EndpointAuthEndpointCapabilityCertV1,
        Self::EndpointAuthGenerationAnchorPopV1,
        Self::EndpointAuthReconfirmationHolderV1,
        Self::EndpointAuthRecoveryPolicyCertV1,
        Self::EndpointAuthRecoveryPolicyRepublicationDeviceApprovalV1,
        Self::EndpointLivenessAttestationV1,
        Self::HttpMessageSignatureV1,
        Self::IdentityInlineRecoveryProofV1,
        Self::IdentityRecoveryDevicePossessionV1,
        Self::IdentityRecoveryPolicySignatureV1,
        Self::IdentityRecoveryProofV1,
        Self::IdentityRecoveryReceiptSignatureV1,
        Self::IdentityCreationControlProofV1,
        Self::KeyBackupActiveSeriesSignatureV1,
        Self::KeyBackupSignatureV1,
        Self::KeyBackupUnlockProofSignatureV1,
        Self::KeyTransparencyLeafV1,
        Self::KeyTransparencyLogHeadV1,
        Self::KeypackageClaimTerminalReceiptV1,
        Self::KeypackageConsumeReceiptV1,
        Self::KeypackagePeerClaimAuthorizationV1,
        Self::KeypackagePeerClaimReceiptV1,
        Self::KeypackageClaimAttestationV1,
        Self::MediaBackendTokenV1,
        Self::MediaParticipantBindingV1,
        Self::MediaSfuAnswerV1,
        Self::MlsRecipientDurableReceiptV1,
        Self::MlsClaimFinalityV1,
        Self::MlsJoinAdmissionReceiptV1,
        Self::MlsJoinClaimTerminalReceiptV1,
        Self::MlsJoinCommitmentV1,
        Self::MlsJoinDeviceCheckV1,
        Self::MlsJoinReservationV1,
        Self::MlsLeafAllocationV1,
        Self::MlsRosterAuthorityManifestV1,
        Self::MlsWelcomeDeliverySignatureV1,
        Self::PeerContactControlReceiptV1,
        Self::PeerContactMirrorReceiptV1,
        Self::ProjectHeadFreshnessSignatureV1,
        Self::RealmOrganizationStatementV1,
        Self::RealmActorContentBackupAdmissionSignatureV1,
        Self::RealmActorContentBackupConfirmationSignatureV1,
        Self::RealmActorContentBackupOfferSignatureV1,
        Self::RealmActorControlAcceptanceSignatureV1,
        Self::RealmActorCreationSignatureV1,
        Self::RealmActorManagerAcceptanceSignatureV1,
        Self::RealmActorMaterialSignatureV1,
        Self::RealmActorRecoveryAcceptanceSignatureV1,
        Self::RealmAuthorityCurrentAssertionSignatureV1,
        Self::RealmAuthorityHandoffNewAcceptanceSignatureV1,
        Self::RealmAuthorityHandoffOldSignatureV1,
        Self::RealmOwnerTransferAcceptanceSignatureV1,
        Self::RealmSnapshotSignatureV1,
        Self::RecoveryPolicyApprovalSignatureV1,
        Self::SecurityRotationAaApprovalV1,
        Self::StreamCommitSignatureV1,
    ];

    pub const ACCOUNT_REGISTRATION_CONTROL_PROOF_V1: &'static str =
        "ak.account_registration_control_proof.v1";
    pub const ACCOUNTABILITY_SCOPE_SET_V1: &'static str = "ak.accountability_scope_set.v1";
    pub const AGENT_BIRTH_ANCHOR_BINDING_V1: &'static str = "ak.agent.birth_anchor_binding.v1";
    pub const AGENT_AUTHORITY_STATE_EVIDENCE_V1: &'static str =
        "ak.agent_authority_state_evidence.v1";
    pub const AGENT_REQUESTED_SCOPE_DISCLOSURE_PROOF_V1: &'static str =
        "ak.agent_requested_scope_disclosure_proof.v1";
    pub const AGENT_SESSION_GRANT_REQUEST_SIGNATURE_V1: &'static str =
        "ak.agent_session_grant_request_signature.v1";
    pub const APPLET_CONFIGURATION_OUTCOME_V1: &'static str = "ak.applet.configuration_outcome.v1";
    pub const APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_PROOF_V1: &'static str =
        "ak.applet_managed_actor_authoring_request_proof.v1";
    pub const APPROVAL_SIGNATURE_V1: &'static str = "ak.approval.signature.v1";
    pub const CALL_INVITATION_ADMISSION_V1: &'static str = "ak.call.invitation.admission.v1";
    pub const CALL_INVITATION_V1: &'static str = "ak.call.invitation.v1";
    pub const CALL_VOLUNTARY_JOIN_V1: &'static str = "ak.call.voluntary_join.v1";
    pub const COMPLETION_ATTESTATION_SIGNATURE_V1: &'static str =
        "ak.completion_attestation_signature.v1";
    pub const CONSENT_CURRENT_READ_V1: &'static str = "ak.consent.current_read.v1";
    pub const CONTACT_COMPARISON_PEER_V1: &'static str = "ak.contact.comparison.peer.v1";
    pub const CONTACT_COMPARISON_READER_V1: &'static str = "ak.contact.comparison.reader.v1";
    pub const CONTACT_CONTACT_CURRENT_PROOF_V1: &'static str =
        "ak.contact.contact_current_proof.v1";
    pub const CONTACT_CONTACT_LINEAGE_V1: &'static str = "ak.contact.contact_lineage.v1";
    pub const CONTACT_GLARE_CONCURRENCY_ATTESTATION_V1: &'static str =
        "ak.contact.glare_concurrency_attestation.v1";
    pub const CONTACT_GLARE_UNCONSUMED_SLOT_V1: &'static str =
        "ak.contact.glare_unconsumed_slot.v1";
    pub const CONTACT_INTRODUCTION_APPROVER_V1: &'static str =
        "ak.contact.introduction.approver.v1";
    pub const CONTACT_INTRODUCTION_CANDIDATE_V1: &'static str =
        "ak.contact.introduction.candidate.v1";
    pub const CONTACT_NO_OUTGOING_SLOT_V1: &'static str = "ak.contact.no_outgoing_slot.v1";
    pub const CONTACT_NORMAL_RESPONSE_ACCEPTANCE_RECEIPT_V1: &'static str =
        "ak.contact.normal_response_acceptance_receipt.v1";
    pub const CONTACT_REJECT_ACCEPTANCE_RECEIPT_V1: &'static str =
        "ak.contact.reject_acceptance_receipt.v1";
    pub const CONTACT_REQUEST_ACCEPTANCE_RECEIPT_V1: &'static str =
        "ak.contact.request_acceptance_receipt.v1";
    pub const CONTROLLER_ACCOUNT_GATE_V1: &'static str = "ak.controller_account_gate.v1";
    pub const DEVICE_AUTHORIZE_ACCEPTED_DEVICE_POSSESSION_PROOF_V1: &'static str =
        "ak.device_authorize_accepted_device_possession_proof.v1";
    pub const DEVICE_AUTHORIZE_POSSESSION_PROOF_V1: &'static str =
        "ak.device_authorize_possession_proof.v1";
    pub const DEVICE_AUTHORIZE_REALM_ACTOR_POSSESSION_PROOF_V1: &'static str =
        "ak.device_authorize_realm_actor_possession_proof.v1";
    pub const DEVICE_AUTHORIZE_RECOVERY_POSSESSION_PROOF_V1: &'static str =
        "ak.device_authorize_recovery_possession_proof.v1";
    pub const ENDPOINT_AUTH_ACCOUNT_GENERATION_CERT_V1: &'static str =
        "ak.endpoint_auth.account_generation_cert.v1";
    pub const ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1: &'static str =
        "ak.endpoint_auth.capability_candidate_pop.v1";
    pub const ENDPOINT_AUTH_ENDPOINT_CAPABILITY_CERT_V1: &'static str =
        "ak.endpoint_auth.endpoint_capability_cert.v1";
    pub const ENDPOINT_AUTH_GENERATION_ANCHOR_POP_V1: &'static str =
        "ak.endpoint_auth.generation_anchor_pop.v1";
    pub const ENDPOINT_AUTH_RECONFIRMATION_HOLDER_V1: &'static str =
        "ak.endpoint_auth.reconfirmation_holder.v1";
    pub const ENDPOINT_AUTH_RECOVERY_POLICY_CERT_V1: &'static str =
        "ak.endpoint_auth.recovery_policy_cert.v1";
    pub const ENDPOINT_AUTH_RECOVERY_POLICY_REPUBLICATION_DEVICE_APPROVAL_V1: &'static str =
        "ak.endpoint_auth.recovery_policy_republication_device_approval.v1";
    pub const ENDPOINT_LIVENESS_ATTESTATION_V1: &'static str =
        "ak.endpoint_liveness_attestation.v1";
    pub const HTTP_MESSAGE_SIGNATURE_V1: &'static str = "ak.http_message_signature.v1";
    pub const IDENTITY_INLINE_RECOVERY_PROOF_V1: &'static str =
        "ak.identity.inline_recovery_proof.v1";
    pub const IDENTITY_RECOVERY_DEVICE_POSSESSION_V1: &'static str =
        "ak.identity.recovery_device_possession.v1";
    pub const IDENTITY_RECOVERY_POLICY_SIGNATURE_V1: &'static str =
        "ak.identity.recovery_policy.signature.v1";
    pub const IDENTITY_RECOVERY_PROOF_V1: &'static str = "ak.identity.recovery_proof.v1";
    pub const IDENTITY_RECOVERY_RECEIPT_SIGNATURE_V1: &'static str =
        "ak.identity.recovery_receipt.signature.v1";
    pub const IDENTITY_CREATION_CONTROL_PROOF_V1: &'static str =
        "ak.identity_creation_control_proof.v1";
    pub const KEY_BACKUP_ACTIVE_SERIES_SIGNATURE_V1: &'static str =
        "ak.key_backup_active_series_signature.v1";
    pub const KEY_BACKUP_SIGNATURE_V1: &'static str = "ak.key_backup_signature.v1";
    pub const KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1: &'static str =
        "ak.key_backup_unlock_proof_signature.v1";
    pub const KEY_TRANSPARENCY_LEAF_V1: &'static str = "ak.key_transparency_leaf.v1";
    pub const KEY_TRANSPARENCY_LOG_HEAD_V1: &'static str = "ak.key_transparency_log_head.v1";
    pub const KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1: &'static str =
        "ak.keypackage.claim_terminal_receipt.v1";
    pub const KEYPACKAGE_CONSUME_RECEIPT_V1: &'static str = "ak.keypackage.consume_receipt.v1";
    pub const KEYPACKAGE_PEER_CLAIM_AUTHORIZATION_V1: &'static str =
        "ak.keypackage.peer_claim_authorization.v1";
    pub const KEYPACKAGE_PEER_CLAIM_RECEIPT_V1: &'static str =
        "ak.keypackage.peer_claim_receipt.v1";
    pub const KEYPACKAGE_CLAIM_ATTESTATION_V1: &'static str = "ak.keypackage_claim_attestation.v1";
    pub const MEDIA_BACKEND_TOKEN_V1: &'static str = "ak.media.backend_token.v1";
    pub const MEDIA_PARTICIPANT_BINDING_V1: &'static str = "ak.media.participant_binding.v1";
    pub const MEDIA_SFU_ANSWER_V1: &'static str = "ak.media.sfu_answer.v1";
    pub const MLS_RECIPIENT_DURABLE_RECEIPT_V1: &'static str =
        "ak.mls.recipient_durable_receipt.v1";
    pub const MLS_CLAIM_FINALITY_V1: &'static str = "ak.mls_claim_finality.v1";
    pub const MLS_JOIN_ADMISSION_RECEIPT_V1: &'static str = "ak.mls_join_admission_receipt.v1";
    pub const MLS_JOIN_CLAIM_TERMINAL_RECEIPT_V1: &'static str =
        "ak.mls_join_claim_terminal_receipt.v1";
    pub const MLS_JOIN_COMMITMENT_V1: &'static str = "ak.mls_join_commitment.v1";
    pub const MLS_JOIN_DEVICE_CHECK_V1: &'static str = "ak.mls_join_device_check.v1";
    pub const MLS_JOIN_RESERVATION_V1: &'static str = "ak.mls_join_reservation.v1";
    pub const MLS_LEAF_ALLOCATION_V1: &'static str = "ak.mls_leaf_allocation.v1";
    pub const MLS_ROSTER_AUTHORITY_MANIFEST_V1: &'static str =
        "ak.mls_roster_authority_manifest.v1";
    pub const MLS_WELCOME_DELIVERY_SIGNATURE_V1: &'static str =
        "ak.mls_welcome_delivery_signature.v1";
    pub const PEER_CONTACT_CONTROL_RECEIPT_V1: &'static str = "ak.peer_contact.control_receipt.v1";
    pub const PEER_CONTACT_MIRROR_RECEIPT_V1: &'static str = "ak.peer_contact.mirror_receipt.v1";
    pub const PROJECT_HEAD_FRESHNESS_SIGNATURE_V1: &'static str =
        "ak.project_head_freshness_signature.v1";
    pub const REALM_ORGANIZATION_STATEMENT_V1: &'static str = "ak.realm.organization.statement.v1";
    pub const REALM_ACTOR_CONTENT_BACKUP_ADMISSION_SIGNATURE_V1: &'static str =
        "ak.realm_actor_content_backup_admission_signature.v1";
    pub const REALM_ACTOR_CONTENT_BACKUP_CONFIRMATION_SIGNATURE_V1: &'static str =
        "ak.realm_actor_content_backup_confirmation_signature.v1";
    pub const REALM_ACTOR_CONTENT_BACKUP_OFFER_SIGNATURE_V1: &'static str =
        "ak.realm_actor_content_backup_offer_signature.v1";
    pub const REALM_ACTOR_CONTROL_ACCEPTANCE_SIGNATURE_V1: &'static str =
        "ak.realm_actor_control_acceptance_signature.v1";
    pub const REALM_ACTOR_CREATION_SIGNATURE_V1: &'static str =
        "ak.realm_actor_creation_signature.v1";
    pub const REALM_ACTOR_MANAGER_ACCEPTANCE_SIGNATURE_V1: &'static str =
        "ak.realm_actor_manager_acceptance_signature.v1";
    pub const REALM_ACTOR_MATERIAL_SIGNATURE_V1: &'static str =
        "ak.realm_actor_material_signature.v1";
    pub const REALM_ACTOR_RECOVERY_ACCEPTANCE_SIGNATURE_V1: &'static str =
        "ak.realm_actor_recovery_acceptance_signature.v1";
    pub const REALM_AUTHORITY_CURRENT_ASSERTION_SIGNATURE_V1: &'static str =
        "ak.realm_authority_current_assertion_signature.v1";
    pub const REALM_AUTHORITY_HANDOFF_NEW_ACCEPTANCE_SIGNATURE_V1: &'static str =
        "ak.realm_authority_handoff_new_acceptance_signature.v1";
    pub const REALM_AUTHORITY_HANDOFF_OLD_SIGNATURE_V1: &'static str =
        "ak.realm_authority_handoff_old_signature.v1";
    pub const REALM_OWNER_TRANSFER_ACCEPTANCE_SIGNATURE_V1: &'static str =
        "ak.realm_owner_transfer_acceptance_signature.v1";
    pub const REALM_SNAPSHOT_SIGNATURE_V1: &'static str = "ak.realm_snapshot_signature.v1";
    pub const RECOVERY_POLICY_APPROVAL_SIGNATURE_V1: &'static str =
        "ak.recovery_policy_approval.signature.v1";
    pub const SECURITY_ROTATION_AA_APPROVAL_V1: &'static str =
        "ak.security_rotation_aa_approval.v1";
    pub const STREAM_COMMIT_SIGNATURE_V1: &'static str = "ak.stream_commit_signature.v1";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountRegistrationControlProofV1 => Self::ACCOUNT_REGISTRATION_CONTROL_PROOF_V1,
            Self::AccountabilityScopeSetV1 => Self::ACCOUNTABILITY_SCOPE_SET_V1,
            Self::AgentBirthAnchorBindingV1 => Self::AGENT_BIRTH_ANCHOR_BINDING_V1,
            Self::AgentAuthorityStateEvidenceV1 => Self::AGENT_AUTHORITY_STATE_EVIDENCE_V1,
            Self::AgentRequestedScopeDisclosureProofV1 => {
                Self::AGENT_REQUESTED_SCOPE_DISCLOSURE_PROOF_V1
            }
            Self::AgentSessionGrantRequestSignatureV1 => {
                Self::AGENT_SESSION_GRANT_REQUEST_SIGNATURE_V1
            }
            Self::AppletConfigurationOutcomeV1 => Self::APPLET_CONFIGURATION_OUTCOME_V1,
            Self::AppletManagedActorAuthoringRequestProofV1 => {
                Self::APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_PROOF_V1
            }
            Self::ApprovalSignatureV1 => Self::APPROVAL_SIGNATURE_V1,
            Self::CallInvitationAdmissionV1 => Self::CALL_INVITATION_ADMISSION_V1,
            Self::CallInvitationV1 => Self::CALL_INVITATION_V1,
            Self::CallVoluntaryJoinV1 => Self::CALL_VOLUNTARY_JOIN_V1,
            Self::CompletionAttestationSignatureV1 => Self::COMPLETION_ATTESTATION_SIGNATURE_V1,
            Self::ConsentCurrentReadV1 => Self::CONSENT_CURRENT_READ_V1,
            Self::ContactComparisonPeerV1 => Self::CONTACT_COMPARISON_PEER_V1,
            Self::ContactComparisonReaderV1 => Self::CONTACT_COMPARISON_READER_V1,
            Self::ContactContactCurrentProofV1 => Self::CONTACT_CONTACT_CURRENT_PROOF_V1,
            Self::ContactContactLineageV1 => Self::CONTACT_CONTACT_LINEAGE_V1,
            Self::ContactGlareConcurrencyAttestationV1 => {
                Self::CONTACT_GLARE_CONCURRENCY_ATTESTATION_V1
            }
            Self::ContactGlareUnconsumedSlotV1 => Self::CONTACT_GLARE_UNCONSUMED_SLOT_V1,
            Self::ContactIntroductionApproverV1 => Self::CONTACT_INTRODUCTION_APPROVER_V1,
            Self::ContactIntroductionCandidateV1 => Self::CONTACT_INTRODUCTION_CANDIDATE_V1,
            Self::ContactNoOutgoingSlotV1 => Self::CONTACT_NO_OUTGOING_SLOT_V1,
            Self::ContactNormalResponseAcceptanceReceiptV1 => {
                Self::CONTACT_NORMAL_RESPONSE_ACCEPTANCE_RECEIPT_V1
            }
            Self::ContactRejectAcceptanceReceiptV1 => Self::CONTACT_REJECT_ACCEPTANCE_RECEIPT_V1,
            Self::ContactRequestAcceptanceReceiptV1 => Self::CONTACT_REQUEST_ACCEPTANCE_RECEIPT_V1,
            Self::ControllerAccountGateV1 => Self::CONTROLLER_ACCOUNT_GATE_V1,
            Self::DeviceAuthorizeAcceptedDevicePossessionProofV1 => {
                Self::DEVICE_AUTHORIZE_ACCEPTED_DEVICE_POSSESSION_PROOF_V1
            }
            Self::DeviceAuthorizePossessionProofV1 => Self::DEVICE_AUTHORIZE_POSSESSION_PROOF_V1,
            Self::DeviceAuthorizeRealmActorPossessionProofV1 => {
                Self::DEVICE_AUTHORIZE_REALM_ACTOR_POSSESSION_PROOF_V1
            }
            Self::DeviceAuthorizeRecoveryPossessionProofV1 => {
                Self::DEVICE_AUTHORIZE_RECOVERY_POSSESSION_PROOF_V1
            }
            Self::EndpointAuthAccountGenerationCertV1 => {
                Self::ENDPOINT_AUTH_ACCOUNT_GENERATION_CERT_V1
            }
            Self::EndpointAuthCapabilityCandidatePopV1 => {
                Self::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1
            }
            Self::EndpointAuthEndpointCapabilityCertV1 => {
                Self::ENDPOINT_AUTH_ENDPOINT_CAPABILITY_CERT_V1
            }
            Self::EndpointAuthGenerationAnchorPopV1 => Self::ENDPOINT_AUTH_GENERATION_ANCHOR_POP_V1,
            Self::EndpointAuthReconfirmationHolderV1 => {
                Self::ENDPOINT_AUTH_RECONFIRMATION_HOLDER_V1
            }
            Self::EndpointAuthRecoveryPolicyCertV1 => Self::ENDPOINT_AUTH_RECOVERY_POLICY_CERT_V1,
            Self::EndpointAuthRecoveryPolicyRepublicationDeviceApprovalV1 => {
                Self::ENDPOINT_AUTH_RECOVERY_POLICY_REPUBLICATION_DEVICE_APPROVAL_V1
            }
            Self::EndpointLivenessAttestationV1 => Self::ENDPOINT_LIVENESS_ATTESTATION_V1,
            Self::HttpMessageSignatureV1 => Self::HTTP_MESSAGE_SIGNATURE_V1,
            Self::IdentityInlineRecoveryProofV1 => Self::IDENTITY_INLINE_RECOVERY_PROOF_V1,
            Self::IdentityRecoveryDevicePossessionV1 => {
                Self::IDENTITY_RECOVERY_DEVICE_POSSESSION_V1
            }
            Self::IdentityRecoveryPolicySignatureV1 => Self::IDENTITY_RECOVERY_POLICY_SIGNATURE_V1,
            Self::IdentityRecoveryProofV1 => Self::IDENTITY_RECOVERY_PROOF_V1,
            Self::IdentityRecoveryReceiptSignatureV1 => {
                Self::IDENTITY_RECOVERY_RECEIPT_SIGNATURE_V1
            }
            Self::IdentityCreationControlProofV1 => Self::IDENTITY_CREATION_CONTROL_PROOF_V1,
            Self::KeyBackupActiveSeriesSignatureV1 => Self::KEY_BACKUP_ACTIVE_SERIES_SIGNATURE_V1,
            Self::KeyBackupSignatureV1 => Self::KEY_BACKUP_SIGNATURE_V1,
            Self::KeyBackupUnlockProofSignatureV1 => Self::KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1,
            Self::KeyTransparencyLeafV1 => Self::KEY_TRANSPARENCY_LEAF_V1,
            Self::KeyTransparencyLogHeadV1 => Self::KEY_TRANSPARENCY_LOG_HEAD_V1,
            Self::KeypackageClaimTerminalReceiptV1 => Self::KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1,
            Self::KeypackageConsumeReceiptV1 => Self::KEYPACKAGE_CONSUME_RECEIPT_V1,
            Self::KeypackagePeerClaimAuthorizationV1 => {
                Self::KEYPACKAGE_PEER_CLAIM_AUTHORIZATION_V1
            }
            Self::KeypackagePeerClaimReceiptV1 => Self::KEYPACKAGE_PEER_CLAIM_RECEIPT_V1,
            Self::KeypackageClaimAttestationV1 => Self::KEYPACKAGE_CLAIM_ATTESTATION_V1,
            Self::MediaBackendTokenV1 => Self::MEDIA_BACKEND_TOKEN_V1,
            Self::MediaParticipantBindingV1 => Self::MEDIA_PARTICIPANT_BINDING_V1,
            Self::MediaSfuAnswerV1 => Self::MEDIA_SFU_ANSWER_V1,
            Self::MlsRecipientDurableReceiptV1 => Self::MLS_RECIPIENT_DURABLE_RECEIPT_V1,
            Self::MlsClaimFinalityV1 => Self::MLS_CLAIM_FINALITY_V1,
            Self::MlsJoinAdmissionReceiptV1 => Self::MLS_JOIN_ADMISSION_RECEIPT_V1,
            Self::MlsJoinClaimTerminalReceiptV1 => Self::MLS_JOIN_CLAIM_TERMINAL_RECEIPT_V1,
            Self::MlsJoinCommitmentV1 => Self::MLS_JOIN_COMMITMENT_V1,
            Self::MlsJoinDeviceCheckV1 => Self::MLS_JOIN_DEVICE_CHECK_V1,
            Self::MlsJoinReservationV1 => Self::MLS_JOIN_RESERVATION_V1,
            Self::MlsLeafAllocationV1 => Self::MLS_LEAF_ALLOCATION_V1,
            Self::MlsRosterAuthorityManifestV1 => Self::MLS_ROSTER_AUTHORITY_MANIFEST_V1,
            Self::MlsWelcomeDeliverySignatureV1 => Self::MLS_WELCOME_DELIVERY_SIGNATURE_V1,
            Self::PeerContactControlReceiptV1 => Self::PEER_CONTACT_CONTROL_RECEIPT_V1,
            Self::PeerContactMirrorReceiptV1 => Self::PEER_CONTACT_MIRROR_RECEIPT_V1,
            Self::ProjectHeadFreshnessSignatureV1 => Self::PROJECT_HEAD_FRESHNESS_SIGNATURE_V1,
            Self::RealmOrganizationStatementV1 => Self::REALM_ORGANIZATION_STATEMENT_V1,
            Self::RealmActorContentBackupAdmissionSignatureV1 => {
                Self::REALM_ACTOR_CONTENT_BACKUP_ADMISSION_SIGNATURE_V1
            }
            Self::RealmActorContentBackupConfirmationSignatureV1 => {
                Self::REALM_ACTOR_CONTENT_BACKUP_CONFIRMATION_SIGNATURE_V1
            }
            Self::RealmActorContentBackupOfferSignatureV1 => {
                Self::REALM_ACTOR_CONTENT_BACKUP_OFFER_SIGNATURE_V1
            }
            Self::RealmActorControlAcceptanceSignatureV1 => {
                Self::REALM_ACTOR_CONTROL_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmActorCreationSignatureV1 => Self::REALM_ACTOR_CREATION_SIGNATURE_V1,
            Self::RealmActorManagerAcceptanceSignatureV1 => {
                Self::REALM_ACTOR_MANAGER_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmActorMaterialSignatureV1 => Self::REALM_ACTOR_MATERIAL_SIGNATURE_V1,
            Self::RealmActorRecoveryAcceptanceSignatureV1 => {
                Self::REALM_ACTOR_RECOVERY_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmAuthorityCurrentAssertionSignatureV1 => {
                Self::REALM_AUTHORITY_CURRENT_ASSERTION_SIGNATURE_V1
            }
            Self::RealmAuthorityHandoffNewAcceptanceSignatureV1 => {
                Self::REALM_AUTHORITY_HANDOFF_NEW_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmAuthorityHandoffOldSignatureV1 => {
                Self::REALM_AUTHORITY_HANDOFF_OLD_SIGNATURE_V1
            }
            Self::RealmOwnerTransferAcceptanceSignatureV1 => {
                Self::REALM_OWNER_TRANSFER_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmSnapshotSignatureV1 => Self::REALM_SNAPSHOT_SIGNATURE_V1,
            Self::RecoveryPolicyApprovalSignatureV1 => Self::RECOVERY_POLICY_APPROVAL_SIGNATURE_V1,
            Self::SecurityRotationAaApprovalV1 => Self::SECURITY_ROTATION_AA_APPROVAL_V1,
            Self::StreamCommitSignatureV1 => Self::STREAM_COMMIT_SIGNATURE_V1,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::ACCOUNT_REGISTRATION_CONTROL_PROOF_V1 => {
                Some(Self::AccountRegistrationControlProofV1)
            }
            Self::ACCOUNTABILITY_SCOPE_SET_V1 => Some(Self::AccountabilityScopeSetV1),
            Self::AGENT_BIRTH_ANCHOR_BINDING_V1 => Some(Self::AgentBirthAnchorBindingV1),
            Self::AGENT_AUTHORITY_STATE_EVIDENCE_V1 => Some(Self::AgentAuthorityStateEvidenceV1),
            Self::AGENT_REQUESTED_SCOPE_DISCLOSURE_PROOF_V1 => {
                Some(Self::AgentRequestedScopeDisclosureProofV1)
            }
            Self::AGENT_SESSION_GRANT_REQUEST_SIGNATURE_V1 => {
                Some(Self::AgentSessionGrantRequestSignatureV1)
            }
            Self::APPLET_CONFIGURATION_OUTCOME_V1 => Some(Self::AppletConfigurationOutcomeV1),
            Self::APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_PROOF_V1 => {
                Some(Self::AppletManagedActorAuthoringRequestProofV1)
            }
            Self::APPROVAL_SIGNATURE_V1 => Some(Self::ApprovalSignatureV1),
            Self::CALL_INVITATION_ADMISSION_V1 => Some(Self::CallInvitationAdmissionV1),
            Self::CALL_INVITATION_V1 => Some(Self::CallInvitationV1),
            Self::CALL_VOLUNTARY_JOIN_V1 => Some(Self::CallVoluntaryJoinV1),
            Self::COMPLETION_ATTESTATION_SIGNATURE_V1 => {
                Some(Self::CompletionAttestationSignatureV1)
            }
            Self::CONSENT_CURRENT_READ_V1 => Some(Self::ConsentCurrentReadV1),
            Self::CONTACT_COMPARISON_PEER_V1 => Some(Self::ContactComparisonPeerV1),
            Self::CONTACT_COMPARISON_READER_V1 => Some(Self::ContactComparisonReaderV1),
            Self::CONTACT_CONTACT_CURRENT_PROOF_V1 => Some(Self::ContactContactCurrentProofV1),
            Self::CONTACT_CONTACT_LINEAGE_V1 => Some(Self::ContactContactLineageV1),
            Self::CONTACT_GLARE_CONCURRENCY_ATTESTATION_V1 => {
                Some(Self::ContactGlareConcurrencyAttestationV1)
            }
            Self::CONTACT_GLARE_UNCONSUMED_SLOT_V1 => Some(Self::ContactGlareUnconsumedSlotV1),
            Self::CONTACT_INTRODUCTION_APPROVER_V1 => Some(Self::ContactIntroductionApproverV1),
            Self::CONTACT_INTRODUCTION_CANDIDATE_V1 => Some(Self::ContactIntroductionCandidateV1),
            Self::CONTACT_NO_OUTGOING_SLOT_V1 => Some(Self::ContactNoOutgoingSlotV1),
            Self::CONTACT_NORMAL_RESPONSE_ACCEPTANCE_RECEIPT_V1 => {
                Some(Self::ContactNormalResponseAcceptanceReceiptV1)
            }
            Self::CONTACT_REJECT_ACCEPTANCE_RECEIPT_V1 => {
                Some(Self::ContactRejectAcceptanceReceiptV1)
            }
            Self::CONTACT_REQUEST_ACCEPTANCE_RECEIPT_V1 => {
                Some(Self::ContactRequestAcceptanceReceiptV1)
            }
            Self::CONTROLLER_ACCOUNT_GATE_V1 => Some(Self::ControllerAccountGateV1),
            Self::DEVICE_AUTHORIZE_ACCEPTED_DEVICE_POSSESSION_PROOF_V1 => {
                Some(Self::DeviceAuthorizeAcceptedDevicePossessionProofV1)
            }
            Self::DEVICE_AUTHORIZE_POSSESSION_PROOF_V1 => {
                Some(Self::DeviceAuthorizePossessionProofV1)
            }
            Self::DEVICE_AUTHORIZE_REALM_ACTOR_POSSESSION_PROOF_V1 => {
                Some(Self::DeviceAuthorizeRealmActorPossessionProofV1)
            }
            Self::DEVICE_AUTHORIZE_RECOVERY_POSSESSION_PROOF_V1 => {
                Some(Self::DeviceAuthorizeRecoveryPossessionProofV1)
            }
            Self::ENDPOINT_AUTH_ACCOUNT_GENERATION_CERT_V1 => {
                Some(Self::EndpointAuthAccountGenerationCertV1)
            }
            Self::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1 => {
                Some(Self::EndpointAuthCapabilityCandidatePopV1)
            }
            Self::ENDPOINT_AUTH_ENDPOINT_CAPABILITY_CERT_V1 => {
                Some(Self::EndpointAuthEndpointCapabilityCertV1)
            }
            Self::ENDPOINT_AUTH_GENERATION_ANCHOR_POP_V1 => {
                Some(Self::EndpointAuthGenerationAnchorPopV1)
            }
            Self::ENDPOINT_AUTH_RECONFIRMATION_HOLDER_V1 => {
                Some(Self::EndpointAuthReconfirmationHolderV1)
            }
            Self::ENDPOINT_AUTH_RECOVERY_POLICY_CERT_V1 => {
                Some(Self::EndpointAuthRecoveryPolicyCertV1)
            }
            Self::ENDPOINT_AUTH_RECOVERY_POLICY_REPUBLICATION_DEVICE_APPROVAL_V1 => {
                Some(Self::EndpointAuthRecoveryPolicyRepublicationDeviceApprovalV1)
            }
            Self::ENDPOINT_LIVENESS_ATTESTATION_V1 => Some(Self::EndpointLivenessAttestationV1),
            Self::HTTP_MESSAGE_SIGNATURE_V1 => Some(Self::HttpMessageSignatureV1),
            Self::IDENTITY_INLINE_RECOVERY_PROOF_V1 => Some(Self::IdentityInlineRecoveryProofV1),
            Self::IDENTITY_RECOVERY_DEVICE_POSSESSION_V1 => {
                Some(Self::IdentityRecoveryDevicePossessionV1)
            }
            Self::IDENTITY_RECOVERY_POLICY_SIGNATURE_V1 => {
                Some(Self::IdentityRecoveryPolicySignatureV1)
            }
            Self::IDENTITY_RECOVERY_PROOF_V1 => Some(Self::IdentityRecoveryProofV1),
            Self::IDENTITY_RECOVERY_RECEIPT_SIGNATURE_V1 => {
                Some(Self::IdentityRecoveryReceiptSignatureV1)
            }
            Self::IDENTITY_CREATION_CONTROL_PROOF_V1 => Some(Self::IdentityCreationControlProofV1),
            Self::KEY_BACKUP_ACTIVE_SERIES_SIGNATURE_V1 => {
                Some(Self::KeyBackupActiveSeriesSignatureV1)
            }
            Self::KEY_BACKUP_SIGNATURE_V1 => Some(Self::KeyBackupSignatureV1),
            Self::KEY_BACKUP_UNLOCK_PROOF_SIGNATURE_V1 => {
                Some(Self::KeyBackupUnlockProofSignatureV1)
            }
            Self::KEY_TRANSPARENCY_LEAF_V1 => Some(Self::KeyTransparencyLeafV1),
            Self::KEY_TRANSPARENCY_LOG_HEAD_V1 => Some(Self::KeyTransparencyLogHeadV1),
            Self::KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1 => {
                Some(Self::KeypackageClaimTerminalReceiptV1)
            }
            Self::KEYPACKAGE_CONSUME_RECEIPT_V1 => Some(Self::KeypackageConsumeReceiptV1),
            Self::KEYPACKAGE_PEER_CLAIM_AUTHORIZATION_V1 => {
                Some(Self::KeypackagePeerClaimAuthorizationV1)
            }
            Self::KEYPACKAGE_PEER_CLAIM_RECEIPT_V1 => Some(Self::KeypackagePeerClaimReceiptV1),
            Self::KEYPACKAGE_CLAIM_ATTESTATION_V1 => Some(Self::KeypackageClaimAttestationV1),
            Self::MEDIA_BACKEND_TOKEN_V1 => Some(Self::MediaBackendTokenV1),
            Self::MEDIA_PARTICIPANT_BINDING_V1 => Some(Self::MediaParticipantBindingV1),
            Self::MEDIA_SFU_ANSWER_V1 => Some(Self::MediaSfuAnswerV1),
            Self::MLS_RECIPIENT_DURABLE_RECEIPT_V1 => Some(Self::MlsRecipientDurableReceiptV1),
            Self::MLS_CLAIM_FINALITY_V1 => Some(Self::MlsClaimFinalityV1),
            Self::MLS_JOIN_ADMISSION_RECEIPT_V1 => Some(Self::MlsJoinAdmissionReceiptV1),
            Self::MLS_JOIN_CLAIM_TERMINAL_RECEIPT_V1 => Some(Self::MlsJoinClaimTerminalReceiptV1),
            Self::MLS_JOIN_COMMITMENT_V1 => Some(Self::MlsJoinCommitmentV1),
            Self::MLS_JOIN_DEVICE_CHECK_V1 => Some(Self::MlsJoinDeviceCheckV1),
            Self::MLS_JOIN_RESERVATION_V1 => Some(Self::MlsJoinReservationV1),
            Self::MLS_LEAF_ALLOCATION_V1 => Some(Self::MlsLeafAllocationV1),
            Self::MLS_ROSTER_AUTHORITY_MANIFEST_V1 => Some(Self::MlsRosterAuthorityManifestV1),
            Self::MLS_WELCOME_DELIVERY_SIGNATURE_V1 => Some(Self::MlsWelcomeDeliverySignatureV1),
            Self::PEER_CONTACT_CONTROL_RECEIPT_V1 => Some(Self::PeerContactControlReceiptV1),
            Self::PEER_CONTACT_MIRROR_RECEIPT_V1 => Some(Self::PeerContactMirrorReceiptV1),
            Self::PROJECT_HEAD_FRESHNESS_SIGNATURE_V1 => {
                Some(Self::ProjectHeadFreshnessSignatureV1)
            }
            Self::REALM_ORGANIZATION_STATEMENT_V1 => Some(Self::RealmOrganizationStatementV1),
            Self::REALM_ACTOR_CONTENT_BACKUP_ADMISSION_SIGNATURE_V1 => {
                Some(Self::RealmActorContentBackupAdmissionSignatureV1)
            }
            Self::REALM_ACTOR_CONTENT_BACKUP_CONFIRMATION_SIGNATURE_V1 => {
                Some(Self::RealmActorContentBackupConfirmationSignatureV1)
            }
            Self::REALM_ACTOR_CONTENT_BACKUP_OFFER_SIGNATURE_V1 => {
                Some(Self::RealmActorContentBackupOfferSignatureV1)
            }
            Self::REALM_ACTOR_CONTROL_ACCEPTANCE_SIGNATURE_V1 => {
                Some(Self::RealmActorControlAcceptanceSignatureV1)
            }
            Self::REALM_ACTOR_CREATION_SIGNATURE_V1 => Some(Self::RealmActorCreationSignatureV1),
            Self::REALM_ACTOR_MANAGER_ACCEPTANCE_SIGNATURE_V1 => {
                Some(Self::RealmActorManagerAcceptanceSignatureV1)
            }
            Self::REALM_ACTOR_MATERIAL_SIGNATURE_V1 => Some(Self::RealmActorMaterialSignatureV1),
            Self::REALM_ACTOR_RECOVERY_ACCEPTANCE_SIGNATURE_V1 => {
                Some(Self::RealmActorRecoveryAcceptanceSignatureV1)
            }
            Self::REALM_AUTHORITY_CURRENT_ASSERTION_SIGNATURE_V1 => {
                Some(Self::RealmAuthorityCurrentAssertionSignatureV1)
            }
            Self::REALM_AUTHORITY_HANDOFF_NEW_ACCEPTANCE_SIGNATURE_V1 => {
                Some(Self::RealmAuthorityHandoffNewAcceptanceSignatureV1)
            }
            Self::REALM_AUTHORITY_HANDOFF_OLD_SIGNATURE_V1 => {
                Some(Self::RealmAuthorityHandoffOldSignatureV1)
            }
            Self::REALM_OWNER_TRANSFER_ACCEPTANCE_SIGNATURE_V1 => {
                Some(Self::RealmOwnerTransferAcceptanceSignatureV1)
            }
            Self::REALM_SNAPSHOT_SIGNATURE_V1 => Some(Self::RealmSnapshotSignatureV1),
            Self::RECOVERY_POLICY_APPROVAL_SIGNATURE_V1 => {
                Some(Self::RecoveryPolicyApprovalSignatureV1)
            }
            Self::SECURITY_ROTATION_AA_APPROVAL_V1 => Some(Self::SecurityRotationAaApprovalV1),
            Self::STREAM_COMMIT_SIGNATURE_V1 => Some(Self::StreamCommitSignatureV1),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum AeadProfileId {
    Chacha20Poly1305V1,
    Xchacha20Poly1305V1,
}

impl AeadProfileId {
    pub const ALL: &'static [Self] = &[Self::Chacha20Poly1305V1, Self::Xchacha20Poly1305V1];

    pub const CHACHA20_POLY1305_V1: &'static str = "ak.aead.chacha20_poly1305.v1";
    pub const XCHACHA20_POLY1305_V1: &'static str = "ak.aead.xchacha20_poly1305.v1";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chacha20Poly1305V1 => Self::CHACHA20_POLY1305_V1,
            Self::Xchacha20Poly1305V1 => Self::XCHACHA20_POLY1305_V1,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::CHACHA20_POLY1305_V1 => Some(Self::Chacha20Poly1305V1),
            Self::XCHACHA20_POLY1305_V1 => Some(Self::Xchacha20Poly1305V1),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum HpkeSuiteId {
    P256AeadAes256gcmV1,
    X25519AeadAes256gcmV1,
    X25519AeadChacha20poly1305V1,
    XwingAeadChacha20poly1305V1,
}

impl HpkeSuiteId {
    pub const ALL: &'static [Self] = &[
        Self::P256AeadAes256gcmV1,
        Self::X25519AeadAes256gcmV1,
        Self::X25519AeadChacha20poly1305V1,
        Self::XwingAeadChacha20poly1305V1,
    ];

    pub const P256_AEAD_AES256GCM_V1: &'static str = "ak.hpke_p256_aead_aes256gcm.v1";
    pub const X25519_AEAD_AES256GCM_V1: &'static str = "ak.hpke_x25519_aead_aes256gcm.v1";
    pub const X25519_AEAD_CHACHA20POLY1305_V1: &'static str =
        "ak.hpke_x25519_aead_chacha20poly1305.v1";
    pub const XWING_AEAD_CHACHA20POLY1305_V1: &'static str =
        "ak.hpke_xwing_aead_chacha20poly1305.v1";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::P256AeadAes256gcmV1 => Self::P256_AEAD_AES256GCM_V1,
            Self::X25519AeadAes256gcmV1 => Self::X25519_AEAD_AES256GCM_V1,
            Self::X25519AeadChacha20poly1305V1 => Self::X25519_AEAD_CHACHA20POLY1305_V1,
            Self::XwingAeadChacha20poly1305V1 => Self::XWING_AEAD_CHACHA20POLY1305_V1,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::P256_AEAD_AES256GCM_V1 => Some(Self::P256AeadAes256gcmV1),
            Self::X25519_AEAD_AES256GCM_V1 => Some(Self::X25519AeadAes256gcmV1),
            Self::X25519_AEAD_CHACHA20POLY1305_V1 => Some(Self::X25519AeadChacha20poly1305V1),
            Self::XWING_AEAD_CHACHA20POLY1305_V1 => Some(Self::XwingAeadChacha20poly1305V1),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum HpkeSurfaceId {
    FileTransferKeyEnvelope,
    KeyBackupRealmActorRecovery,
    KeyBackupRecoveryPublicKey,
    MlsHistoryGrant,
    RealmActorContentBackupSealedHandover,
}

impl HpkeSurfaceId {
    pub const ALL: &'static [Self] = &[
        Self::FileTransferKeyEnvelope,
        Self::KeyBackupRealmActorRecovery,
        Self::KeyBackupRecoveryPublicKey,
        Self::MlsHistoryGrant,
        Self::RealmActorContentBackupSealedHandover,
    ];

    pub const FILE_TRANSFER_KEY_ENVELOPE: &'static str = "file_transfer_key_envelope";
    pub const KEY_BACKUP_REALM_ACTOR_RECOVERY: &'static str = "key_backup_realm_actor_recovery";
    pub const KEY_BACKUP_RECOVERY_PUBLIC_KEY: &'static str = "key_backup_recovery_public_key";
    pub const MLS_HISTORY_GRANT: &'static str = "mls_history_grant";
    pub const REALM_ACTOR_CONTENT_BACKUP_SEALED_HANDOVER: &'static str =
        "realm_actor_content_backup_sealed_handover";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileTransferKeyEnvelope => Self::FILE_TRANSFER_KEY_ENVELOPE,
            Self::KeyBackupRealmActorRecovery => Self::KEY_BACKUP_REALM_ACTOR_RECOVERY,
            Self::KeyBackupRecoveryPublicKey => Self::KEY_BACKUP_RECOVERY_PUBLIC_KEY,
            Self::MlsHistoryGrant => Self::MLS_HISTORY_GRANT,
            Self::RealmActorContentBackupSealedHandover => {
                Self::REALM_ACTOR_CONTENT_BACKUP_SEALED_HANDOVER
            }
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::FILE_TRANSFER_KEY_ENVELOPE => Some(Self::FileTransferKeyEnvelope),
            Self::KEY_BACKUP_REALM_ACTOR_RECOVERY => Some(Self::KeyBackupRealmActorRecovery),
            Self::KEY_BACKUP_RECOVERY_PUBLIC_KEY => Some(Self::KeyBackupRecoveryPublicKey),
            Self::MLS_HISTORY_GRANT => Some(Self::MlsHistoryGrant),
            Self::REALM_ACTOR_CONTENT_BACKUP_SEALED_HANDOVER => {
                Some(Self::RealmActorContentBackupSealedHandover)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpkeSurfaceDescriptor {
    pub id: HpkeSurfaceId,
    pub schema_ref: &'static str,
    pub selector_field: Option<&'static str>,
    pub selector_required: bool,
    pub default_hpke_suite: HpkeSuiteId,
    pub allowed_hpke_suites: &'static [HpkeSuiteId],
    pub hpke_info: &'static str,
    pub hpke_aad: &'static str,
    pub info_equals_aad: bool,
    pub vector_id: &'static str,
}

pub const HPKE_SURFACES: &[HpkeSurfaceDescriptor] = &[
    HpkeSurfaceDescriptor {
        id: HpkeSurfaceId::FileTransferKeyEnvelope,
        schema_ref: "schemas/file-transfer.schema.json#/$defs/key_envelope",
        selector_field: Some("encryption_profile"),
        selector_required: true,
        default_hpke_suite: HpkeSuiteId::X25519AeadChacha20poly1305V1,
        allowed_hpke_suites: &[HpkeSuiteId::X25519AeadChacha20poly1305V1],
        hpke_info: "RFC8785_JCS(file_transfer_key_aad) per file-transfer.md section 4 (exact sender branch, no sent_at)",
        hpke_aad: "RFC8785_JCS(file_transfer_key_aad) per file-transfer.md section 4 (exact sender branch, no sent_at)",
        info_equals_aad: true,
        vector_id: "ak.vector.hpke.x25519_chacha20poly1305_base.v1",
    },
    HpkeSurfaceDescriptor {
        id: HpkeSurfaceId::KeyBackupRealmActorRecovery,
        schema_ref: "schemas/key-backup.schema.json",
        selector_field: Some("encryption.hpke_suite"),
        selector_required: true,
        default_hpke_suite: HpkeSuiteId::X25519AeadChacha20poly1305V1,
        allowed_hpke_suites: &[HpkeSuiteId::X25519AeadChacha20poly1305V1],
        hpke_info: "RFC8785_JCS({backup_id,series_id,series_sequence,actor_id,backup_kind,backup_version,created_at})",
        hpke_aad: "RFC8785_JCS(base) per key-management.md section 7.2 including complete authorization_binding",
        info_equals_aad: false,
        vector_id: "ak.vector.realm_actor.content_backup.v1",
    },
    HpkeSurfaceDescriptor {
        id: HpkeSurfaceId::KeyBackupRecoveryPublicKey,
        schema_ref: "schemas/key-backup.schema.json",
        selector_field: Some("encryption.hpke_suite"),
        selector_required: false,
        default_hpke_suite: HpkeSuiteId::X25519AeadChacha20poly1305V1,
        allowed_hpke_suites: &[
            HpkeSuiteId::X25519AeadChacha20poly1305V1,
            HpkeSuiteId::X25519AeadAes256gcmV1,
        ],
        hpke_info: "RFC8785_JCS({backup_id,series_id,series_sequence,actor_id,backup_kind,backup_version,created_at})",
        hpke_aad: "RFC8785_JCS(base) per key-management.md section 7.2 including capture_segment iff call_capture_segment_key",
        info_equals_aad: false,
        vector_id: "ak.vector.crypto.content_history.v1",
    },
    HpkeSurfaceDescriptor {
        id: HpkeSurfaceId::MlsHistoryGrant,
        schema_ref: "schemas/content-encryption.schema.json#/$defs/history_grant",
        selector_field: None,
        selector_required: false,
        default_hpke_suite: HpkeSuiteId::X25519AeadChacha20poly1305V1,
        allowed_hpke_suites: &[HpkeSuiteId::X25519AeadChacha20poly1305V1],
        hpke_info: "RFC8785_JCS({recipient,recipient_hpke_key_base64url,recipient_key_event_id,history_cut,expires_at,selector})",
        hpke_aad: "RFC8785_JCS({recipient,recipient_hpke_key_base64url,recipient_key_event_id,history_cut,expires_at,selector})",
        info_equals_aad: true,
        vector_id: "ak.vector.crypto.content_history.v1",
    },
    HpkeSurfaceDescriptor {
        id: HpkeSurfaceId::RealmActorContentBackupSealedHandover,
        schema_ref: "schemas/keys-operations.schema.json#/$defs/realm_actor_content_backup_sealed_handover",
        selector_field: Some("hpke_suite"),
        selector_required: true,
        default_hpke_suite: HpkeSuiteId::X25519AeadChacha20poly1305V1,
        allowed_hpke_suites: &[HpkeSuiteId::X25519AeadChacha20poly1305V1],
        hpke_info: "UTF8(\"ak.realm_actor_content_backup_handover.v1\\n\") || RFC8785_JCS({realm_actor_id,manager_ref,new_service_id,offer_digest,inventory_digest})",
        hpke_aad: "RFC8785_JCS(complete signed offer)",
        info_equals_aad: false,
        vector_id: "ak.vector.realm_actor.content_backup.v1",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum ExporterLabelId {
    BlobContentKeyV1,
    ContentV1,
    EpochContentRootV1,
    ReactionRoutingRootV1,
    ReactionRoutingV1,
    RtcFrameKeyV1,
    RtcRecordingKeyV1,
    RtcTranscriptKeyV1,
    SignalRootV1,
    SignalV1,
}

impl ExporterLabelId {
    pub const ALL: &'static [Self] = &[
        Self::BlobContentKeyV1,
        Self::ContentV1,
        Self::EpochContentRootV1,
        Self::ReactionRoutingRootV1,
        Self::ReactionRoutingV1,
        Self::RtcFrameKeyV1,
        Self::RtcRecordingKeyV1,
        Self::RtcTranscriptKeyV1,
        Self::SignalRootV1,
        Self::SignalV1,
    ];

    pub const BLOB_CONTENT_KEY_V1: &'static str = "ak.blob-content-key-v1";
    pub const CONTENT_V1: &'static str = "ak.content-v1";
    pub const EPOCH_CONTENT_ROOT_V1: &'static str = "ak.epoch-content-root-v1";
    pub const REACTION_ROUTING_ROOT_V1: &'static str = "ak.reaction-routing-root-v1";
    pub const REACTION_ROUTING_V1: &'static str = "ak.reaction-routing-v1";
    pub const RTC_FRAME_KEY_V1: &'static str = "ak.rtc-frame-key-v1";
    pub const RTC_RECORDING_KEY_V1: &'static str = "ak.rtc-recording-key-v1";
    pub const RTC_TRANSCRIPT_KEY_V1: &'static str = "ak.rtc-transcript-key-v1";
    pub const SIGNAL_ROOT_V1: &'static str = "ak.signal-root-v1";
    pub const SIGNAL_V1: &'static str = "ak.signal-v1";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlobContentKeyV1 => Self::BLOB_CONTENT_KEY_V1,
            Self::ContentV1 => Self::CONTENT_V1,
            Self::EpochContentRootV1 => Self::EPOCH_CONTENT_ROOT_V1,
            Self::ReactionRoutingRootV1 => Self::REACTION_ROUTING_ROOT_V1,
            Self::ReactionRoutingV1 => Self::REACTION_ROUTING_V1,
            Self::RtcFrameKeyV1 => Self::RTC_FRAME_KEY_V1,
            Self::RtcRecordingKeyV1 => Self::RTC_RECORDING_KEY_V1,
            Self::RtcTranscriptKeyV1 => Self::RTC_TRANSCRIPT_KEY_V1,
            Self::SignalRootV1 => Self::SIGNAL_ROOT_V1,
            Self::SignalV1 => Self::SIGNAL_V1,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::BLOB_CONTENT_KEY_V1 => Some(Self::BlobContentKeyV1),
            Self::CONTENT_V1 => Some(Self::ContentV1),
            Self::EPOCH_CONTENT_ROOT_V1 => Some(Self::EpochContentRootV1),
            Self::REACTION_ROUTING_ROOT_V1 => Some(Self::ReactionRoutingRootV1),
            Self::REACTION_ROUTING_V1 => Some(Self::ReactionRoutingV1),
            Self::RTC_FRAME_KEY_V1 => Some(Self::RtcFrameKeyV1),
            Self::RTC_RECORDING_KEY_V1 => Some(Self::RtcRecordingKeyV1),
            Self::RTC_TRANSCRIPT_KEY_V1 => Some(Self::RtcTranscriptKeyV1),
            Self::SIGNAL_ROOT_V1 => Some(Self::SignalRootV1),
            Self::SIGNAL_V1 => Some(Self::SignalV1),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofContextDescriptor {
    pub id: ProofContextId,
    pub context: &'static str,
    pub object_family: &'static str,
    pub consumer_operation: Option<&'static str>,
    pub binding_fields: &'static [&'static str],
    pub schema_ref: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExporterLabelDescriptor {
    pub id: ExporterLabelId,
    pub label: &'static str,
    pub primitive: Option<&'static str>,
    pub context_fields: &'static [&'static str],
    pub output_bytes: &'static str,
    pub empty_context_forbidden: bool,
    pub forbid_reuse_with: &'static [&'static str],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgorithmSuiteDescriptor {
    pub canonical_id: &'static str,
    pub status: &'static str,
    pub role: &'static str,
    pub profile_gate: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsExtensionDescriptor {
    pub name: &'static str,
    pub codepoint: &'static str,
    pub status: &'static str,
    pub profile_id: Option<&'static str>,
    pub rejection_error: Option<&'static str>,
}

pub const PROOF_CONTEXTS: &[ProofContextDescriptor] = &[
    ProofContextDescriptor {
        id: ProofContextId::AccountErasureRecoverProofV1,
        context: "ak.account_erasure_recover_proof.v1",
        object_family: "account_erasure_recover",
        consumer_operation: None,
        binding_fields: &[
            "purpose",
            "target_service_id",
            "account_id",
            "request_id",
            "issued_at",
        ],
        schema_ref: "schemas/account-operations.schema.json#/$defs/account_erasure_recover_request_body",
    },
    ProofContextDescriptor {
        id: ProofContextId::AccountStatusRecordProofV1,
        context: "ak.account_status_record_proof.v1",
        object_family: "account_status_record",
        consumer_operation: None,
        binding_fields: &["payload_digest", "verification_method", "created_at"],
        schema_ref: "schemas/account-operations.schema.json#/$defs/account_status_record",
    },
    ProofContextDescriptor {
        id: ProofContextId::AccountStatusReplicationReceiptProofV1,
        context: "ak.account_status_replication_receipt_proof.v1",
        object_family: "account_status_replication_receipt",
        consumer_operation: None,
        binding_fields: &["payload_digest", "verification_method", "created_at"],
        schema_ref: "schemas/account-operations.schema.json#/$defs/account_status_receipt",
    },
    ProofContextDescriptor {
        id: ProofContextId::AccountabilityGrantProofV1,
        context: "ak.accountability_grant_proof.v1",
        object_family: "accountability_grant",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "issuer_id",
            "subject_id",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/accountability-grant.schema.json",
    },
    ProofContextDescriptor {
        id: ProofContextId::AgentActionRequestAttestationV1,
        context: "ak.agent_action_request_attestation.v1",
        object_family: "home_request_descriptor_attestation",
        consumer_operation: None,
        binding_fields: &[
            "home_station_id",
            "controller_account_id",
            "agent_id",
            "target_realm_id",
            "request_id",
            "request_event_id",
            "request_canonical_digest",
            "proposed_action",
            "target_descriptor",
            "request_expires_at",
            "verification_method",
        ],
        schema_ref: "schemas/agent-operations.schema.json#/$defs/home_request_descriptor_attestation",
    },
    ProofContextDescriptor {
        id: ProofContextId::AgentRuntimeKeyClaimProofV1,
        context: "ak.agent_runtime_key_claim_proof.v1",
        object_family: "agent_runtime_key_claim",
        consumer_operation: None,
        binding_fields: &[
            "agent_account_id",
            "controller_account_id",
            "principal_control_realm_id",
            "public_key_digest",
            "attestation_digest",
            "signature_algorithm",
            "created_at",
            "expires_at",
        ],
        schema_ref: "schemas/agent-operations.schema.json#/$defs/agent_runtime_key_claim",
    },
    ProofContextDescriptor {
        id: ProofContextId::AgentSessionRefreshProofV1,
        context: "ak.agent_session_refresh_proof.v1",
        object_family: "agent_session_refresh_proof",
        consumer_operation: None,
        binding_fields: &[
            "request_canonical_digest",
            "audience_id",
            "issued_at",
            "expires_at",
            "verification_method",
        ],
        schema_ref: "schemas/service-operation-dtos.schema.json#/$defs/AgentSessionRefreshProof",
    },
    ProofContextDescriptor {
        id: ProofContextId::AppletPackageProofV1,
        context: "ak.applet_package_proof.v1",
        object_family: "applet_package",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "applet_id",
            "controller_principal_id",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/applet-package.schema.json",
    },
    ProofContextDescriptor {
        id: ProofContextId::EventProofV1,
        context: "ak.event_proof.v1",
        object_family: "event_envelope",
        consumer_operation: None,
        binding_fields: &[
            "event_digest",
            "actor_id",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/event-envelope.schema.json#/$defs/event_proof",
    },
    ProofContextDescriptor {
        id: ProofContextId::ExtensionManifestProofV1,
        context: "ak.extension_manifest_proof.v1",
        object_family: "extension_manifest",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "extension_id",
            "publisher_id",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/extension-manifest.schema.json",
    },
    ProofContextDescriptor {
        id: ProofContextId::HandleClaimProofV1,
        context: "ak.handle_claim_proof.v1",
        object_family: "handle_claim",
        consumer_operation: None,
        binding_fields: &[
            "kind",
            "verification_method",
            "payload_digest",
            "created_at",
            "domain",
            "audience",
            "proof_purpose",
        ],
        schema_ref: "schemas/handle-claim.schema.json#/$defs/handle_claim_core",
    },
    ProofContextDescriptor {
        id: ProofContextId::HandleClaimRevocationV1,
        context: "ak.handle_claim_revocation.v1",
        object_family: "handle_claim_revocation",
        consumer_operation: None,
        binding_fields: &[
            "kind",
            "verification_method",
            "payload_digest",
            "created_at",
            "domain",
            "audience",
            "proof_purpose",
        ],
        schema_ref: "schemas/handle-claim.schema.json#/$defs/handle_claim_revocation",
    },
    ProofContextDescriptor {
        id: ProofContextId::HandleClaimStatusV1,
        context: "ak.handle_claim_status.v1",
        object_family: "handle_claim_status",
        consumer_operation: None,
        binding_fields: &[
            "kind",
            "verification_method",
            "payload_digest",
            "created_at",
            "domain",
            "audience",
            "proof_purpose",
        ],
        schema_ref: "schemas/handle-claim.schema.json#/$defs/handle_claim_status_view",
    },
    ProofContextDescriptor {
        id: ProofContextId::IdentityReceiptProofV1,
        context: "ak.identity_receipt_proof.v1",
        object_family: "identity_receipt",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "registry_id",
            "subject_did",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/identity-receipt.schema.json",
    },
    ProofContextDescriptor {
        id: ProofContextId::JoinGateProofV1,
        context: "ak.join_gate_proof.v1",
        object_family: "join_gate_proof",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "gate_id",
            "realm_id",
            "applicant_actor_id",
            "policy_digest",
            "verification_method",
            "created_at",
        ],
        schema_ref: "schemas/event-payload.schema.json#/$defs/join_gate_proof",
    },
    ProofContextDescriptor {
        id: ProofContextId::KeyBackupDeleteProofV1,
        context: "ak.key_backup_delete_proof.v1",
        object_family: "key_backup_delete_authority",
        consumer_operation: Some("ak.self.keys.backup.command.erase.v1"),
        binding_fields: &[
            "payload_digest",
            "operation",
            "authority_branch",
            "min_device_count?",
            "recovery_service_id?",
            "request_id",
            "account_id",
            "backup_id",
            "tail_backup_id",
            "policy_authority_commit_ref",
            "root_authority_commit_ref",
            "active_series_id",
            "series_pointer_revision",
            "series_tail_mutation_revision",
            "reason?",
            "challenge_token",
            "challenge",
            "audience",
            "service_id",
            "issued_at",
            "expires_at",
            "verification_method",
            "created_at",
        ],
        schema_ref: "schemas/high-risk-authority-proof.schema.json",
    },
    ProofContextDescriptor {
        id: ProofContextId::MimiContentMappingReceiptProofV1,
        context: "ak.mimi_content_mapping_receipt_proof.v1",
        object_family: "mimi_content_mapping_receipt",
        consumer_operation: None,
        binding_fields: &[
            "receipt_kind",
            "profile",
            "mimi_room_uri",
            "source_format",
            "target_format",
            "original_envelope_digest",
            "mapped_operation_id",
            "mapped_event_id",
        ],
        schema_ref: "schemas/mimi-interop.schema.json#/$defs/content_mapping_receipt",
    },
    ProofContextDescriptor {
        id: ProofContextId::MimiProviderDirectoryProofV1,
        context: "ak.mimi_provider_directory_proof.v1",
        object_family: "mimi_provider_directory",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "schema",
            "service_id",
            "service_kind",
            "supported_profiles",
            "mimi",
            "verification_method",
            "created_at",
        ],
        schema_ref: "schemas/mimi-interop.schema.json#/$defs/provider_directory",
    },
    ProofContextDescriptor {
        id: ProofContextId::MimiRequestConsentRequestProofV1,
        context: "ak.mimi_request_consent_request_proof.v1",
        object_family: "mimi_request_consent_request",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "issuer",
            "operation_id",
            "holder_account_id",
            "purpose",
            "verification_method",
            "created_at",
            "domain",
            "audience",
        ],
        schema_ref: "schemas/mimi-operations.schema.json#/$defs/mimi_request_consent_request_body",
    },
    ProofContextDescriptor {
        id: ProofContextId::MimiUpdateConsentRequestProofV1,
        context: "ak.mimi_update_consent_request_proof.v1",
        object_family: "mimi_update_consent_request",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "issuer",
            "operation_id",
            "consent_id",
            "decision",
            "verification_method",
            "created_at",
            "domain",
            "audience",
        ],
        schema_ref: "schemas/mimi-operations.schema.json#/$defs/mimi_update_consent_request_body",
    },
    ProofContextDescriptor {
        id: ProofContextId::OrganizationRegistrationControlProofV1,
        context: "ak.organization_registration_control_proof.v1",
        object_family: "organization_registration_control_proof",
        consumer_operation: None,
        binding_fields: &[
            "challenge_id",
            "organization_id",
            "organization_did",
            "local_admin_subject_id",
            "version_id",
            "log_head_digest",
            "verification_method",
            "created_at",
        ],
        schema_ref: "schemas/service-operation-dtos.schema.json#/$defs/OrganizationControlProof",
    },
    ProofContextDescriptor {
        id: ProofContextId::OrganizationRegistrationReceiptProofV1,
        context: "ak.organization_registration_receipt_proof.v1",
        object_family: "organization_registration_receipt",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "issuer_id",
            "registration_receipt_id",
            "organization_id",
            "organization_did",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/service-operation-dtos.schema.json#/$defs/OrganizationRegistrationReceipt",
    },
    ProofContextDescriptor {
        id: ProofContextId::PrincipalLocatorProofV1,
        context: "ak.principal_locator_proof.v1",
        object_family: "principal_locator",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "account_id",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/principal-locator.schema.json",
    },
    ProofContextDescriptor {
        id: ProofContextId::PrincipalResolutionProjectionAttestationProofV1,
        context: "ak.principal_resolution_projection_attestation_proof.v1",
        object_family: "principal_resolution_projection_attestation",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "account_id",
            "resolution_projection",
            "method_history_evidence_digest",
            "issued_at",
            "expires_at",
            "verification_method",
            "created_at",
        ],
        schema_ref: "schemas/identity-resolution.schema.json#/$defs/principal_resolution_projection_attestation",
    },
    ProofContextDescriptor {
        id: ProofContextId::PushRegistrationInstallationReceiptProofV1,
        context: "ak.push_registration_installation_receipt_proof.v1",
        object_family: "push_registration_installation_receipt",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "registration_id",
            "push_target_id",
            "state",
            "request_digest",
            "source_station_id",
            "destination_gateway_id",
            "verification_method",
            "created_at",
            "audience",
        ],
        schema_ref: "schemas/push-operations.schema.json#/$defs/push_registration_installation_receipt",
    },
    ProofContextDescriptor {
        id: ProofContextId::RealmInviteLinkAcceptProofV1,
        context: "ak.realm_invite_link.accept_proof.v1",
        object_family: "realm_invite_link_accept",
        consumer_operation: None,
        binding_fields: &[
            "realm_id",
            "realm_invite_link_id",
            "subject_account_id",
            "request_id",
            "audience",
        ],
        schema_ref: "schemas/realm-invite-link.schema.json#/$defs/proof",
    },
    ProofContextDescriptor {
        id: ProofContextId::RealmInviteLinkPreviewProofV1,
        context: "ak.realm_invite_link.preview_proof.v1",
        object_family: "realm_invite_link_preview",
        consumer_operation: None,
        binding_fields: &[
            "realm_id",
            "realm_invite_link_id",
            "subject_account_id",
            "request_id",
            "audience",
        ],
        schema_ref: "schemas/realm-invite-link.schema.json#/$defs/proof",
    },
    ProofContextDescriptor {
        id: ProofContextId::RegistrationDidEvidenceControlProofV1,
        context: "ak.registration_did_evidence_control_proof.v1",
        object_family: "registration_did_evidence_control",
        consumer_operation: None,
        binding_fields: &[
            "principal_id",
            "did",
            "adapter_version",
            "method_history_head",
            "version_id",
            "control_key_digest",
            "method_evidence_digest",
            "verification_method",
            "created_at",
        ],
        schema_ref: "schemas/registration-did-evidence.schema.json#/$defs/registration_did_evidence_draft",
    },
    ProofContextDescriptor {
        id: ProofContextId::ServiceRegistrationReceiptProofV1,
        context: "ak.service_registration_receipt_proof.v1",
        object_family: "service_registration_receipt",
        consumer_operation: None,
        binding_fields: &[
            "payload_digest",
            "provider_id",
            "registration_receipt_id",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/service-operation-dtos.schema.json#/$defs/ServiceRegistrationReceipt",
    },
    ProofContextDescriptor {
        id: ProofContextId::SessionGrantAcceptedDevicePossessionProofV1,
        context: "ak.session_grant_accepted_device_possession_proof.v1",
        object_family: "session_grant_accepted_device_possession",
        consumer_operation: None,
        binding_fields: &[
            "purpose",
            "request_id?",
            "account_subject?",
            "account_handoff_grant_digest?",
            "predecessor_session_grant_ref?",
            "account_id",
            "device_id",
            "audience_id",
            "holder_jkt",
            "session_intent_digest",
            "issued_at",
            "expires_at",
            "verification_method",
        ],
        schema_ref: "schemas/service-operation-dtos.schema.json#/$defs/AcceptedDevicePossessionProof",
    },
    ProofContextDescriptor {
        id: ProofContextId::SignalProofV1,
        context: "ak.signal_proof.v1",
        object_family: "signal_envelope",
        consumer_operation: None,
        binding_fields: &[
            "envelope_digest",
            "sender_actor_id",
            "sender_device_id?",
            "verification_method",
            "created_at",
            "domain?",
            "audience?",
        ],
        schema_ref: "schemas/signal-envelope.schema.json",
    },
];

pub const EXPORTER_LABELS: &[ExporterLabelDescriptor] = &[
    ExporterLabelDescriptor {
        id: ExporterLabelId::BlobContentKeyV1,
        label: "ak.blob-content-key-v1",
        primitive: Some("ExpandWithLabel"),
        context_fields: &[
            "effective_scope",
            "genesis_event_id",
            "epoch",
            "encryption_profile",
            "encryption_algorithm",
            "content_key_salt",
            "producer",
        ],
        output_bytes: "32",
        empty_context_forbidden: true,
        forbid_reuse_with: &[
            "ak.reaction-routing-root-v1",
            "ak.signal-root-v1",
            "ak.rtc-frame-key-v1",
        ],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::ContentV1,
        label: "ak.content-v1",
        primitive: Some("ExpandWithLabel"),
        context_fields: &[
            "root_ref",
            "purpose",
            "encryption_profile",
            "encryption_algorithm",
            "producer",
            "content_key_salt",
        ],
        output_bytes: "AEAD.Nk",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.signal-root-v1", "ak.reaction-routing-root-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::EpochContentRootV1,
        label: "ak.epoch-content-root-v1",
        primitive: Some("MLS-Exporter"),
        context_fields: &[
            "effective_scope",
            "genesis_event_id",
            "epoch",
            "group_state_event_id",
            "cipher_suite",
            "encryption_backup_policy",
            "backup_strategy_event_id",
        ],
        output_bytes: "32",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.signal-root-v1", "ak.reaction-routing-root-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::ReactionRoutingRootV1,
        label: "ak.reaction-routing-root-v1",
        primitive: Some("MLS-Exporter"),
        context_fields: &["effective_scope"],
        output_bytes: "KDF.Nh",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.signal-root-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::ReactionRoutingV1,
        label: "ak.reaction-routing-v1",
        primitive: Some("ExpandWithLabel"),
        context_fields: &[
            "effective_scope",
            "target_ref",
            "actor_id",
            "routing_window",
        ],
        output_bytes: "32",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.signal-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::RtcFrameKeyV1,
        label: "ak.rtc-frame-key-v1",
        primitive: Some("MLS-Exporter"),
        context_fields: &[
            "frame_key_kind",
            "scope_ref",
            "call_id",
            "epoch_id",
            "endpoint",
        ],
        output_bytes: "32",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.rtc-recording-key-v1", "ak.rtc-transcript-key-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::RtcRecordingKeyV1,
        label: "ak.rtc-recording-key-v1",
        primitive: Some("MLS-Exporter"),
        context_fields: &[
            "scope_ref",
            "call_id",
            "recording_id",
            "recording_start_event_id",
        ],
        output_bytes: "32",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.rtc-frame-key-v1", "ak.rtc-transcript-key-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::RtcTranscriptKeyV1,
        label: "ak.rtc-transcript-key-v1",
        primitive: Some("MLS-Exporter"),
        context_fields: &[
            "scope_ref",
            "call_id",
            "recording_id",
            "transcript_start_event_id",
        ],
        output_bytes: "32",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.rtc-frame-key-v1", "ak.rtc-recording-key-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::SignalRootV1,
        label: "ak.signal-root-v1",
        primitive: Some("MLS-Exporter"),
        context_fields: &["effective_scope"],
        output_bytes: "KDF.Nh",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.reaction-routing-root-v1"],
    },
    ExporterLabelDescriptor {
        id: ExporterLabelId::SignalV1,
        label: "ak.signal-v1",
        primitive: Some("ExpandWithLabel"),
        context_fields: &[
            "actor_id",
            "endpoint",
            "authorization_event_id",
            "signature_key_base64url",
        ],
        output_bytes: "AEAD.Nk",
        empty_context_forbidden: true,
        forbid_reuse_with: &["ak.reaction-routing-v1"],
    },
];

pub const DIGEST_SUITES: &[AlgorithmSuiteDescriptor] = &[
    AlgorithmSuiteDescriptor {
        canonical_id: "blake3",
        status: "active",
        role: "v1_optional_interop",
        profile_gate: Some("ak.profile.hash.blake3.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "cbor.sha256",
        status: "reserved",
        role: "reserved_encoding_extension",
        profile_gate: Some("ak.profile.encoding.cbor.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "sha256",
        status: "active",
        role: "v1_content_address_must",
        profile_gate: None,
    },
];

pub const SIGNATURE_ALGORITHMS: &[AlgorithmSuiteDescriptor] = &[
    AlgorithmSuiteDescriptor {
        canonical_id: "ECDSA-P256-SHA256",
        status: "active",
        role: "v1_optional_interop",
        profile_gate: Some("ak.profile.signature.ecdsa_p256.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "Ed25519",
        status: "active",
        role: "v1_default_must",
        profile_gate: None,
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "Ed25519+ML-DSA-65",
        status: "reserved",
        role: "reserved_hybrid_signature_policy",
        profile_gate: Some("ak.profile.signature.pqc.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "ML-DSA-65",
        status: "reserved",
        role: "reserved_pqc_signature",
        profile_gate: Some("ak.profile.signature.pqc.v1"),
    },
];

pub const HPKE_SUITES: &[AlgorithmSuiteDescriptor] = &[
    AlgorithmSuiteDescriptor {
        canonical_id: "ak.hpke_p256_aead_aes256gcm.v1",
        status: "active",
        role: "v1_profile_gated_interop",
        profile_gate: Some("ak.profile.hpke.p256.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "ak.hpke_x25519_aead_aes256gcm.v1",
        status: "active",
        role: "v1_optional_interop",
        profile_gate: None,
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "ak.hpke_x25519_aead_chacha20poly1305.v1",
        status: "active",
        role: "v1_default_must",
        profile_gate: None,
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "ak.hpke_xwing_aead_chacha20poly1305.v1",
        status: "reserved",
        role: "reserved_pqc_hybrid",
        profile_gate: Some("ak.profile.kem.hybrid_xwing.v1"),
    },
];

pub const MLS_CIPHERSUITES: &[AlgorithmSuiteDescriptor] = &[
    AlgorithmSuiteDescriptor {
        canonical_id: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        status: "active",
        role: "v1_default_must",
        profile_gate: None,
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
        status: "reserved",
        role: "reserved_software_friendly_interop",
        profile_gate: Some("ak.profile.mls_ciphersuite.chacha20poly1305.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
        status: "reserved",
        role: "reserved_pqc_hybrid",
        profile_gate: Some("ak.profile.kem.hybrid_xwing.v1"),
    },
    AlgorithmSuiteDescriptor {
        canonical_id: "MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44",
        status: "reserved",
        role: "reserved_pqc_hybrid_authentication",
        profile_gate: Some("ak.profile.mls_ciphersuite.pq_auth.v1"),
    },
];

pub const MLS_EXTENSIONS: &[MlsExtensionDescriptor] = &[
    MlsExtensionDescriptor {
        name: "mls_governance_binding",
        codepoint: "0xF1C0",
        status: "active",
        profile_id: None,
        rejection_error: None,
    },
    MlsExtensionDescriptor {
        name: "required_capabilities",
        codepoint: "0x0003",
        status: "active",
        profile_id: None,
        rejection_error: None,
    },
];

pub fn proof_context(value: &str) -> Option<&'static ProofContextDescriptor> {
    ProofContextId::from_wire(value).map(proof_context_descriptor)
}

pub const fn proof_context_descriptor(id: ProofContextId) -> &'static ProofContextDescriptor {
    &PROOF_CONTEXTS[id as usize]
}

pub fn exporter_label(value: &str) -> Option<&'static ExporterLabelDescriptor> {
    ExporterLabelId::from_wire(value).map(exporter_label_descriptor)
}

pub const fn exporter_label_descriptor(id: ExporterLabelId) -> &'static ExporterLabelDescriptor {
    &EXPORTER_LABELS[id as usize]
}
