// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/operations-error-mapping.json
// Input: registry/contract-registry.json
// Input: registry/error-code-registry.json
// Entries: operations=189

use crate::{ErrorCode, ReasonCode, ServiceOperationId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationSpecificError {
    Code(ErrorCode),
    Reason(ReasonCode),
}

impl ServiceOperationId {
    pub fn operation_specific_errors(self) -> &'static [OperationSpecificError] {
        OPERATION_SPECIFIC_ERRORS[self as usize]
    }
}

pub const OPERATION_SPECIFIC_ERRORS: &[&[OperationSpecificError]] = &[
    // ak.edge.applet.actor.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.edge.applet.authority_material.read.resolve.v1
    &[],
    // ak.edge.applet.configuration.command.execute.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::AppletRevoked),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
    ],
    // ak.edge.applet.ghost.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.edge.applet.protocol.resource.get.v1
    &[],
    // ak.edge.applet.read.describe.v1
    &[],
    // ak.edge.applet.read.ping.v1
    &[],
    // ak.edge.applet.realm.read.resolve.v1
    &[],
    // ak.edge.applet.third_party_location.read.resolve.v1
    &[],
    // ak.edge.applet.transaction.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Reason(ReasonCode::AppletNamespaceMismatch),
        OperationSpecificError::Reason(ReasonCode::QueueFull),
        OperationSpecificError::Reason(ReasonCode::InvalidMembershipTransition),
        OperationSpecificError::Code(ErrorCode::AppletRevoked),
    ],
    // ak.edge.capture_blob.command.upload.v1
    &[
        OperationSpecificError::Code(ErrorCode::MediaPermissionDenied),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::BlobQuotaExceeded),
        OperationSpecificError::Code(ErrorCode::BlobDigestMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.edge.push.command.notify.v1
    &[
        OperationSpecificError::Code(ErrorCode::PushGatewayUnreachable),
        OperationSpecificError::Code(ErrorCode::PushTargetUnknown),
        OperationSpecificError::Code(ErrorCode::PushPayloadTooLarge),
        OperationSpecificError::Code(ErrorCode::UnsupportedProfile),
        OperationSpecificError::Code(ErrorCode::PushTokenUnknown),
        OperationSpecificError::Code(ErrorCode::PushTokenInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.edge.push.device_registration.command.register.v1
    &[
        OperationSpecificError::Code(ErrorCode::PushGatewayUnreachable),
        OperationSpecificError::Code(ErrorCode::PushTokenInvalid),
    ],
    // ak.edge.push.device_registration.command.unregister.v1
    &[OperationSpecificError::Code(ErrorCode::PushTokenUnknown)],
    // ak.edge.push.registration.command.apply.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::PushTokenInvalid),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.find.directory.read.describe.v1
    &[],
    // ak.find.directory.realm.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.find.directory.realm.read.search.v1
    &[
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.gate.account.authentication_handoff.exchange.create.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.command.logout.v1
    &[],
    // ak.gate.account.command.register.v1
    &[
        OperationSpecificError::Reason(ReasonCode::IdentityCreationChallengeExpired),
        OperationSpecificError::Reason(ReasonCode::IdentityCreationChallengeAlreadyConsumed),
        OperationSpecificError::Reason(ReasonCode::AccountBindingPrincipalMismatch),
        OperationSpecificError::Reason(ReasonCode::CrossDomainReplayRejected),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::FoundingDeviceCommitmentMismatch),
        OperationSpecificError::Reason(ReasonCode::IdentityCreationLeaseFenced),
        OperationSpecificError::Reason(ReasonCode::InitialSessionRequestMismatch),
        OperationSpecificError::Reason(ReasonCode::PcrGenesisConflict),
        OperationSpecificError::Reason(ReasonCode::PcrGenesisUnitInvalid),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.gate.account.device_pairing.command.approve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.gate.account.device_pairing.command.claim_code.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.gate.account.device_pairing.command.confirm.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.gate.account.device_pairing.command.create.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.device_pairing.command.propose.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.gate.account.erasure_request.command.create.v1
    &[
        OperationSpecificError::Code(ErrorCode::ReauthenticationRequired),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.identity_creation.command.abandon.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::IdentityCreationLeaseFenced),
        OperationSpecificError::Reason(ReasonCode::IdentityCreationAlreadyAccepted),
    ],
    // ak.gate.account.read.onboarding.v1
    &[],
    // ak.gate.account.recovery_completion_grant.command.issue.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DeviceGenerationFenced),
        OperationSpecificError::Code(ErrorCode::DeviceReanchorAuthorizeMismatch),
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
    ],
    // ak.gate.account.recovery_policy_approval.command.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::ReauthenticationRequired),
    ],
    // ak.gate.account.security_rotation_approval.command.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::ReauthenticationRequired),
    ],
    // ak.gate.account.session_grant.command.issue.v1
    &[
        OperationSpecificError::Code(ErrorCode::AudienceUnknown),
        OperationSpecificError::Code(ErrorCode::PrincipalUnknown),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayExpired),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayTerminal),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayIndeterminate),
        OperationSpecificError::Reason(ReasonCode::VerificationMethodPrincipalMismatch),
        OperationSpecificError::Reason(ReasonCode::AgentPaused),
        OperationSpecificError::Reason(ReasonCode::AgentDeactivated),
        OperationSpecificError::Reason(ReasonCode::AgentKeyAuthorizationExpired),
        OperationSpecificError::Reason(ReasonCode::AgentKeyScopeReauthorizationRequired),
        OperationSpecificError::Reason(ReasonCode::AgentSessionScopeRefreshRequired),
        OperationSpecificError::Reason(ReasonCode::HumanApprovalRequired),
        OperationSpecificError::Reason(ReasonCode::AccountabilityGrantMissing),
        OperationSpecificError::Reason(ReasonCode::AgentRequestedScopeCommitmentInvalid),
        OperationSpecificError::Code(ErrorCode::DeviceUnauthorized),
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
        OperationSpecificError::Code(ErrorCode::DeviceGenerationFenced),
        OperationSpecificError::Code(ErrorCode::PolicyDenied),
    ],
    // ak.gate.account.session_grant.command.refresh.v1
    &[
        OperationSpecificError::Code(ErrorCode::GrantAlreadyConsumed),
        OperationSpecificError::Code(ErrorCode::SessionLoggedOut),
        OperationSpecificError::Code(ErrorCode::AudienceMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayExpired),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayTerminal),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayIndeterminate),
        OperationSpecificError::Code(ErrorCode::SessionGrantNotFound),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
        OperationSpecificError::Code(ErrorCode::DeviceGenerationFenced),
    ],
    // ak.gate.account.session_grant.command.revoke.v1
    &[
        OperationSpecificError::Code(ErrorCode::SessionGrantNotFound),
        OperationSpecificError::Code(ErrorCode::SessionRevokeSelectorConflict),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::SessionGrantReplayIndeterminate),
    ],
    // ak.open.device_pairing.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.open.device_pairing.read.status.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.open.invite_locator.read.resolve.v1
    &[],
    // ak.open.mimi.identifier.read.lookup.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
    ],
    // ak.open.mimi.provider_directory.resource.get.v1
    &[],
    // ak.open.principal.resolution.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::KeyTransparencyProofMissing),
    ],
    // ak.open.realm_authority_bundle.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.open.service.resolution.resource.get.v1
    &[OperationSpecificError::Reason(ReasonCode::ServiceRouteFork)],
    // ak.peer.account_status.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::AccountStatusRecordStale),
        OperationSpecificError::Reason(ReasonCode::AccountStatusRecordFork),
        OperationSpecificError::Reason(ReasonCode::AccountStatusBindingRollback),
        OperationSpecificError::Reason(ReasonCode::AccountStatusTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::ErasurePendingIsTerminal),
    ],
    // ak.peer.account_status.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.peer.applet.configuration.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::AppletRevoked),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
    ],
    // ak.peer.call.invitation.command.relay.v1
    &[],
    // ak.peer.call.invitation_admission.read.resolve.v1
    &[],
    // ak.peer.call.media_token.exchange.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::FocusMismatch),
        OperationSpecificError::Reason(ReasonCode::UnknownFocusType),
        OperationSpecificError::Reason(ReasonCode::TokenIssuerUnauthorised),
        OperationSpecificError::Reason(ReasonCode::MlsGovernanceBindingStale),
        OperationSpecificError::Reason(ReasonCode::MediaPlaintextServiceNotAuthorised),
        OperationSpecificError::Reason(ReasonCode::MediaServiceFociRequired),
    ],
    // ak.peer.committed_event.read.scan.v1
    &[],
    // ak.peer.consent.command.proxy.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.peer.consent.command.request.v1
    &[OperationSpecificError::Code(ErrorCode::DuplicateConflict)],
    // ak.peer.consent.effect.command.publish.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.peer.consent.read.current.v1
    &[],
    // ak.peer.contact.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
    ],
    // ak.peer.current_state.read.exact.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
    ],
    // ak.peer.erasure_receipt.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::ErasureReceiptAuthorityInvalid),
        OperationSpecificError::Reason(ReasonCode::ErasureReceiptProofInvalid),
    ],
    // ak.peer.erasure_receipt.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.peer.events.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::AppletE2eeJoinUnauthorized),
        OperationSpecificError::Reason(ReasonCode::ApprovalCarrierUnregistered),
        OperationSpecificError::Reason(ReasonCode::ApprovalNonceReused),
        OperationSpecificError::Reason(ReasonCode::ApprovalRequired),
        OperationSpecificError::Reason(ReasonCode::AuthorityRegrantDenied),
        OperationSpecificError::Code(ErrorCode::CallAlreadyAnswered),
        OperationSpecificError::Code(ErrorCode::ClaimRequired),
        OperationSpecificError::Code(ErrorCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DeviceGenerationFenced),
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
        OperationSpecificError::Code(ErrorCode::DeviceUnauthorized),
        OperationSpecificError::Code(ErrorCode::DidMethodSuccessorInvalid),
        OperationSpecificError::Code(ErrorCode::DigestMismatch),
        OperationSpecificError::Reason(ReasonCode::DirectConversationFoundingUnitInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationPairMaterializationConflict),
        OperationSpecificError::Reason(ReasonCode::DirectConversationSlotAlreadyCommitted),
        OperationSpecificError::Code(ErrorCode::DiscussionTrackDisabled),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::EpochMismatch),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::HistoricalDidEvidenceInvalid),
        OperationSpecificError::Code(ErrorCode::HistoryNotVisible),
        OperationSpecificError::Reason(ReasonCode::InvalidMembershipTransition),
        OperationSpecificError::Code(ErrorCode::MembershipCompensationConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PolicyRevisionRollback),
        OperationSpecificError::Code(ErrorCode::Quarantine),
        OperationSpecificError::Code(ErrorCode::QuotaExceeded),
        OperationSpecificError::Code(ErrorCode::RealmFrozen),
        OperationSpecificError::Reason(ReasonCode::RecordingDenied),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::SpaceParentCycle),
        OperationSpecificError::Code(ErrorCode::TrackDisabled),
        OperationSpecificError::Reason(ReasonCode::UnknownEventKind),
        OperationSpecificError::Code(ErrorCode::UnsupportedFeature),
        OperationSpecificError::Code(ErrorCode::CapabilityDenied),
        OperationSpecificError::Reason(ReasonCode::PatchAtomicConflict),
        OperationSpecificError::Reason(ReasonCode::PrimaryTrackRequired),
        OperationSpecificError::Reason(ReasonCode::RealmAliasHomographForbidden),
        OperationSpecificError::Reason(ReasonCode::RealmAliasTaken),
        OperationSpecificError::Reason(ReasonCode::RealmAlreadyExists),
        OperationSpecificError::Reason(ReasonCode::RealmAuthorityControllerMismatch),
        OperationSpecificError::Reason(ReasonCode::RealmAuthorityRootMissing),
        OperationSpecificError::Reason(ReasonCode::WatchMustBeSelf),
        OperationSpecificError::Reason(ReasonCode::PollCloseNotCreator),
    ],
    // ak.peer.invites.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
        OperationSpecificError::Code(ErrorCode::ContactScopeStale),
        OperationSpecificError::Code(ErrorCode::ContactLineageConflict),
    ],
    // ak.peer.keys.keypackage_claim.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.peer.keys.keypackages.command.claim.v1
    &[
        OperationSpecificError::Code(ErrorCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.peer.keys.read.lookup.v1
    &[OperationSpecificError::Code(
        ErrorCode::KeyTransparencyProofMissing,
    )],
    // ak.peer.mimi.consent.command.request.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
    ],
    // ak.peer.mimi.consent.command.update.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.peer.mimi.key_material.exchange.request.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
        OperationSpecificError::Code(ErrorCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.peer.mimi.media.command.proxy_download.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::EgressPolicyDenied),
    ],
    // ak.peer.mimi.message.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
        OperationSpecificError::Code(ErrorCode::MimiE2eeBoundaryUnmarked),
    ],
    // ak.peer.mimi.strand.command.notify.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
    ],
    // ak.peer.mimi.strand.command.update.v1
    &[
        OperationSpecificError::Code(ErrorCode::HttpSignatureInvalid),
        OperationSpecificError::Code(ErrorCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Code(ErrorCode::MimiRoomBindingEventInvalid),
        OperationSpecificError::Code(ErrorCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.peer.mls.claim_finality.read.resolve.v1
    &[],
    // ak.peer.mls.group_state_material.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DigestMismatch),
        OperationSpecificError::Code(ErrorCode::StateMismatch),
        OperationSpecificError::Code(ErrorCode::LimitExceeded),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.mls.recovery_scope.command.reconcile.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.peer.mls.removal_target.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.mls.roster_authority.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.realm_actor.material.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
        OperationSpecificError::Code(ErrorCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.realm_authority.command.handoff.v1
    &[OperationSpecificError::Code(ErrorCode::FailedPrecondition)],
    // ak.peer.realm_join.read.bootstrap.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::UnsupportedFeature),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Code(ErrorCode::LimitExceeded),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::RateLimited),
    ],
    // ak.peer.realm_join.read.preview.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
    ],
    // ak.peer.signal.command.relay.v1
    &[],
    // ak.root.identity.did_operation.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::UnsupportedDidMethod),
        OperationSpecificError::Code(ErrorCode::DidAlreadyExists),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.root.identity.document.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::CurrentDidAuthorityUnavailable),
        OperationSpecificError::Code(ErrorCode::DidNotFound),
        OperationSpecificError::Code(ErrorCode::DidRevoked),
        OperationSpecificError::Code(ErrorCode::UnsupportedDidMethod),
    ],
    // ak.root.identity.log.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::UnsupportedDidMethod),
    ],
    // ak.root.identity.organization_registration.command.ensure.v1
    &[
        OperationSpecificError::Code(ErrorCode::OrganizationRegistrationChallengeInvalid),
        OperationSpecificError::Code(ErrorCode::OrganizationRegistrationControlProofInvalid),
        OperationSpecificError::Code(ErrorCode::OrganizationRegistrationQuorumNotMet),
        OperationSpecificError::Code(ErrorCode::UnsupportedOrganizationRegistrationScope),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::DidNotFound),
        OperationSpecificError::Code(ErrorCode::OrganizationRegistrationRevoked),
        OperationSpecificError::Code(ErrorCode::OrganizationRegistrationStale),
    ],
    // ak.root.identity.organization_registration.command.prepare.v1
    &[
        OperationSpecificError::Code(ErrorCode::DidNotFound),
        OperationSpecificError::Code(ErrorCode::UnsupportedOrganizationRegistrationScope),
    ],
    // ak.root.identity.organization_registration.command.revoke.v1
    &[OperationSpecificError::Code(ErrorCode::DidNotFound)],
    // ak.root.identity.organization_registration.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::DidNotFound)],
    // ak.root.identity.read.describe.v1
    &[],
    // ak.root.identity.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::CurrentDidAuthorityUnavailable),
        OperationSpecificError::Code(ErrorCode::DidNotFound),
        OperationSpecificError::Code(ErrorCode::DidRevoked),
        OperationSpecificError::Code(ErrorCode::KeyTransparencyProofMissing),
        OperationSpecificError::Code(ErrorCode::UnsupportedDidMethod),
    ],
    // ak.root.identity.receipt.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.root.identity.service_registration.command.ensure.v1
    &[
        OperationSpecificError::Code(ErrorCode::ServiceIdentityProviderUnavailable),
        OperationSpecificError::Code(ErrorCode::ServiceRegistrationDenied),
        OperationSpecificError::Code(ErrorCode::ServiceIdentityConflict),
    ],
    // ak.root.identity.service_registration.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::ServiceIdentityProviderUnavailable),
        OperationSpecificError::Code(ErrorCode::DidNotFound),
    ],
    // ak.self.account.current_principal.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Code(ErrorCode::LimitExceeded),
    ],
    // ak.self.account.read.viewer.v1
    &[OperationSpecificError::Code(
        ErrorCode::SourceRefsUnverifiable,
    )],
    // ak.self.account.stream.subscribe.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::RevisionStale),
        OperationSpecificError::Code(ErrorCode::StreamDropped),
        OperationSpecificError::Code(ErrorCode::StreamResyncRequired),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.self.account_data.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.self.account_data.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.actor_private_events.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::CasConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::PolicyViolation),
        OperationSpecificError::Code(ErrorCode::RateLimited),
        OperationSpecificError::Reason(ReasonCode::PushRouteRegistrationRateLimited),
    ],
    // ak.self.actor_profile.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.agent.command.provision.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::AccountabilityGrantMissing),
        OperationSpecificError::Reason(ReasonCode::AgentRequestedScopeCommitmentInvalid),
        OperationSpecificError::Reason(ReasonCode::AgentKeyScopeReauthorizationRequired),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.agent.participation.resource.get.v1
    &[],
    // ak.self.agent.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.self.agent.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.applet.command.install.v1
    &[
        OperationSpecificError::Code(ErrorCode::AppletE2eeJoinUnauthorized),
        OperationSpecificError::Code(ErrorCode::AppletInstallPlanMismatch),
        OperationSpecificError::Code(ErrorCode::AppletNamespaceConflict),
        OperationSpecificError::Code(ErrorCode::AppletNamespacePatternInvalid),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationEpochEvidenceDeactivated),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Reason(ReasonCode::ApprovalCarrierUnregistered),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.applet.command.revoke.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::AppletRevoked),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.applet.configuration.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::AppletRevoked),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
    ],
    // ak.self.applet.install.read.preview.v1
    &[
        OperationSpecificError::Code(ErrorCode::AppletRegistrationEpochEvidenceDeactivated),
        OperationSpecificError::Code(ErrorCode::AppletNamespacePatternInvalid),
        OperationSpecificError::Code(ErrorCode::AppletNamespaceConflict),
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
    ],
    // ak.self.applet.revoke.read.preview.v1
    &[
        OperationSpecificError::Code(ErrorCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.self.authz.effective_grant.read.resolve.v1
    &[],
    // ak.self.blob.command.presign.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::BlobExpired),
        OperationSpecificError::Code(ErrorCode::BlobPresignInvalid),
        OperationSpecificError::Reason(ReasonCode::PresignInvalid),
        OperationSpecificError::Reason(ReasonCode::PresignExpired),
        OperationSpecificError::Reason(ReasonCode::PresignScopeMismatch),
        OperationSpecificError::Reason(ReasonCode::LegalHoldActive),
        OperationSpecificError::Reason(ReasonCode::BlobRedacted),
        OperationSpecificError::Reason(ReasonCode::PrivateAttachment),
        OperationSpecificError::Reason(ReasonCode::DirectDownloadDisallowedPresignForbidden),
        OperationSpecificError::Reason(ReasonCode::RoutingUnlinkabilityPresignForbidden),
    ],
    // ak.self.blob.command.upload.v1
    &[
        OperationSpecificError::Code(ErrorCode::BlobQuotaExceeded),
        OperationSpecificError::Code(ErrorCode::UnsupportedMediaPolicy),
        OperationSpecificError::Code(ErrorCode::BlobDigestMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.blob.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::BlobExpired),
        OperationSpecificError::Code(ErrorCode::BlobPresignInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::RevisionStale),
    ],
    // ak.self.blob.resource.head.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::BlobExpired),
        OperationSpecificError::Code(ErrorCode::BlobPresignInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::RevisionStale),
    ],
    // ak.self.call.invitation.command.send.v1
    &[],
    // ak.self.call.media_token.exchange.issue.v1
    &[
        OperationSpecificError::Code(ErrorCode::CallExpired),
        OperationSpecificError::Code(ErrorCode::CallNotFound),
        OperationSpecificError::Reason(ReasonCode::FocusMismatch),
        OperationSpecificError::Code(ErrorCode::MediaPermissionDenied),
        OperationSpecificError::Reason(ReasonCode::MediaPlaintextServiceNotAuthorised),
        OperationSpecificError::Reason(ReasonCode::MediaServiceFociRequired),
        OperationSpecificError::Reason(ReasonCode::MlsGovernanceBindingStale),
        OperationSpecificError::Code(ErrorCode::SfuNotAllowed),
        OperationSpecificError::Reason(ReasonCode::TokenIssuerUnauthorised),
        OperationSpecificError::Reason(ReasonCode::UnknownFocusType),
    ],
    // ak.self.committed_event.delivery_status.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.committed_event.read.scan.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.committed_event.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.committed_event.stream.subscribe.v1
    &[
        OperationSpecificError::Code(ErrorCode::StreamDropped),
        OperationSpecificError::Code(ErrorCode::StreamResyncRequired),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.self.consent.command.request.v1
    &[OperationSpecificError::Code(ErrorCode::DuplicateConflict)],
    // ak.self.consent.read.current.v1
    &[],
    // ak.self.consent.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.self.contact.command.reject.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
        OperationSpecificError::Code(ErrorCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.contact.command.request.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
        OperationSpecificError::Code(ErrorCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.contact.command.respond.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
        OperationSpecificError::Code(ErrorCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.contact.command.tombstone.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::SourceRefsUnverifiable),
        OperationSpecificError::Code(ErrorCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.contact.prestate.read.resolve.v1
    &[],
    // ak.self.contact.read.list.v1
    &[OperationSpecificError::Code(ErrorCode::CursorInvalid)],
    // ak.self.contact.scope.command.update.v1
    &[
        OperationSpecificError::Code(ErrorCode::ContactLineageConflict),
        OperationSpecificError::Code(ErrorCode::ContactScopeStale),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.current_state.read.exact.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
    ],
    // ak.self.device_messages.command.ack.v1
    &[],
    // ak.self.device_messages.command.send.v1
    &[
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::QuotaExceeded),
    ],
    // ak.self.device_messages.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.self.direct_conversation.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DirectConversationUnavailable),
    ],
    // ak.self.endpoint_reconfirmation.command.exchange.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.endpoint_reconfirmation.command.register.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.events.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::AppletE2eeJoinUnauthorized),
        OperationSpecificError::Reason(ReasonCode::ApprovalCarrierUnregistered),
        OperationSpecificError::Reason(ReasonCode::ApprovalNonceReused),
        OperationSpecificError::Reason(ReasonCode::ApprovalRequired),
        OperationSpecificError::Reason(ReasonCode::AuthorityRegrantDenied),
        OperationSpecificError::Code(ErrorCode::AvatarBlobRefInvalid),
        OperationSpecificError::Code(ErrorCode::CallAlreadyAnswered),
        OperationSpecificError::Code(ErrorCode::ClaimRequired),
        OperationSpecificError::Code(ErrorCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DeviceGenerationFenced),
        OperationSpecificError::Code(ErrorCode::DeviceRevocationPending),
        OperationSpecificError::Code(ErrorCode::DeviceRevoked),
        OperationSpecificError::Code(ErrorCode::DeviceUnauthorized),
        OperationSpecificError::Code(ErrorCode::DidMethodSuccessorInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationFoundingUnitInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationSlotAlreadyCommitted),
        OperationSpecificError::Code(ErrorCode::DiscussionTrackDisabled),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::EpochMismatch),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidMembershipTransition),
        OperationSpecificError::Code(ErrorCode::MembershipCompensationConflict),
        OperationSpecificError::Code(ErrorCode::PolicyRevisionRollback),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::Quarantine),
        OperationSpecificError::Code(ErrorCode::QuotaExceeded),
        OperationSpecificError::Code(ErrorCode::RealmFrozen),
        OperationSpecificError::Reason(ReasonCode::RecordingDenied),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyGenesisNotV1),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicySupersedesInvalid),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyRevisionNotMonotonic),
        OperationSpecificError::Reason(ReasonCode::RecoveryPrincipalIsolation),
        OperationSpecificError::Reason(ReasonCode::RecoveryProofKindUnknown),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::SpaceParentCycle),
        OperationSpecificError::Code(ErrorCode::TrackDisabled),
        OperationSpecificError::Reason(ReasonCode::UnknownEventKind),
        OperationSpecificError::Code(ErrorCode::UnsupportedProfilePatchPath),
        OperationSpecificError::Code(ErrorCode::UnsupportedFeature),
        OperationSpecificError::Code(ErrorCode::CapabilityDenied),
        OperationSpecificError::Reason(ReasonCode::PatchAtomicConflict),
        OperationSpecificError::Reason(ReasonCode::PrimaryTrackRequired),
        OperationSpecificError::Reason(ReasonCode::RealmAliasHomographForbidden),
        OperationSpecificError::Reason(ReasonCode::RealmAliasTaken),
        OperationSpecificError::Reason(ReasonCode::RealmAlreadyExists),
        OperationSpecificError::Reason(ReasonCode::RealmAuthorityControllerMismatch),
        OperationSpecificError::Reason(ReasonCode::RealmAuthorityRootMissing),
        OperationSpecificError::Reason(ReasonCode::WatchMustBeSelf),
        OperationSpecificError::Reason(ReasonCode::AgentKeyScopeReauthorizationRequired),
        OperationSpecificError::Reason(ReasonCode::PollCloseNotCreator),
        OperationSpecificError::Code(ErrorCode::AuthoringRequestExpired),
        OperationSpecificError::Code(ErrorCode::AccountGenerationEquivocation),
        OperationSpecificError::Code(ErrorCode::EndpointDelegationParentRevoked),
        OperationSpecificError::Code(ErrorCode::RecoveryPolicyEquivocation),
        OperationSpecificError::Code(ErrorCode::EndpointAuthorizationInvalid),
    ],
    // ak.self.identity.resolution_audit.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::ParamInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.invite_locator.command.issue.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::RateLimited),
    ],
    // ak.self.invite_locator.command.revoke.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.invite_receive_policy.resource.get.v1
    &[],
    // ak.self.invite_receive_policy.resource.replace.v1
    &[],
    // ak.self.invites.command.dispatch.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.keys.backup.delete_challenge.command.issue.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.keys.backup.unlock_challenge.command.issue.v1
    &[],
    // ak.self.keys.backups.command.erase.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::ChallengeExpired),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.keys.backups.command.unlock.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RecoveryEvidenceUnbound),
        OperationSpecificError::Reason(ReasonCode::BackupRevisionStale),
        OperationSpecificError::Reason(ReasonCode::SeriesChainBroken),
        OperationSpecificError::Code(ErrorCode::SignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::UntrustedBackupSignature),
    ],
    // ak.self.keys.backups.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::LimitExceeded),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.self.keys.backups.resource.replace.v1
    &[
        OperationSpecificError::Reason(ReasonCode::KeyBackupWireSchemaRequired),
        OperationSpecificError::Reason(ReasonCode::SeriesChainBroken),
        OperationSpecificError::Reason(ReasonCode::SeriesPredecessorNotFound),
        OperationSpecificError::Reason(ReasonCode::SeriesSeqNotMonotonic),
        OperationSpecificError::Reason(ReasonCode::UnsupportedAeadProfile),
        OperationSpecificError::Code(ErrorCode::UnsupportedHpkeSuite),
    ],
    // ak.self.keys.keypackage_claim.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::KeypackageUnknown)],
    // ak.self.keys.keypackage_disposal.read.resolve.v1
    &[],
    // ak.self.keys.keypackages.command.claim.v1
    &[
        OperationSpecificError::Code(ErrorCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.keys.keypackages.command.consume.v1
    &[
        OperationSpecificError::Code(ErrorCode::DeviceUnauthorized),
        OperationSpecificError::Code(ErrorCode::KeypackageAlreadyConsumed),
        OperationSpecificError::Code(ErrorCode::KeypackageUnknown),
    ],
    // ak.self.keys.keypackages.command.revoke.v1
    &[
        OperationSpecificError::Code(ErrorCode::KeypackageAlreadyConsumed),
        OperationSpecificError::Code(ErrorCode::KeypackageUnknown),
    ],
    // ak.self.keys.keypackages.command.upload.v1
    &[],
    // ak.self.keys.read.lookup.v1
    &[OperationSpecificError::Code(
        ErrorCode::KeyTransparencyProofMissing,
    )],
    // ak.self.media_service_binding.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Code(ErrorCode::LimitExceeded),
    ],
    // ak.self.mls.content_recovery.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
    ],
    // ak.self.mls.group_state_material.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.mls.join_receipt.command.issue.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::SignatureInvalid),
    ],
    // ak.self.mls.recovery_scope.command.reconcile.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.mls.removal_target.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.mls.roster_authority.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.read_cursor.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
    ],
    // ak.self.realm_actor.material.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
        OperationSpecificError::Code(ErrorCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.realm_join.command.prepare.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::UnsupportedFeature),
        OperationSpecificError::Code(ErrorCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
    ],
    // ak.self.realm_join.read.preview.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
    ],
    // ak.self.realm_link.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.self.realm_organization.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.self.realm_state_snapshot.head.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::RealmStateSnapshotUnavailable),
        OperationSpecificError::Code(ErrorCode::RealmStateSnapshotAuthorityUnverified),
    ],
    // ak.self.realm_state_snapshot.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::RealmStateSnapshotUnavailable),
        OperationSpecificError::Code(ErrorCode::RealmStateSnapshotAuthorityUnverified),
    ],
    // ak.self.realm_stream.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.recovery_policy.resource.get.v1
    &[],
    // ak.self.recovery_session.command.create.v1
    &[OperationSpecificError::Code(
        ErrorCode::RecoveryPolicyMismatch,
    )],
    // ak.self.recovery_session.proof.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::RecoveryEvidenceUnbound),
        OperationSpecificError::Code(ErrorCode::RecoveryPolicyDeviceUnauthorized),
        OperationSpecificError::Code(ErrorCode::RecoveryPolicyMismatch),
        OperationSpecificError::Code(ErrorCode::RecoveryPolicyRevoked),
        OperationSpecificError::Code(ErrorCode::RecoveryProofKindNotAllowed),
        OperationSpecificError::Code(ErrorCode::RecoveryProofKindUnimplemented),
        OperationSpecificError::Reason(ReasonCode::RecoverySessionChallengeMismatch),
        OperationSpecificError::Code(ErrorCode::RecoverySessionNotPending),
    ],
    // ak.self.recovery_session.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.rtc.ice_configuration.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::IceConfigDenied),
        OperationSpecificError::Code(ErrorCode::TurnCredentialExpired),
        OperationSpecificError::Reason(ReasonCode::MediaServiceBindingUncovered),
    ],
    // ak.self.security_transaction.command.continue.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::StateMismatch),
        OperationSpecificError::Reason(ReasonCode::RecoveryReceiptCompletedAtAfterCommit),
    ],
    // ak.self.security_transaction.command.create.v1
    &[
        OperationSpecificError::Code(ErrorCode::DeviceReanchorAuthorityMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.self.security_transaction.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.sidecar.command.ensure.v1
    &[
        OperationSpecificError::Reason(ReasonCode::SidecarCreateDenied),
        OperationSpecificError::Reason(ReasonCode::AgentPaused),
        OperationSpecificError::Reason(ReasonCode::AgentDeactivated),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
    ],
    // ak.self.sidecar.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.self.sidecar.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.signal.command.send.v1
    &[
        OperationSpecificError::Code(ErrorCode::SignalClassDenied),
        OperationSpecificError::Code(ErrorCode::SignalTtlOutOfRange),
        OperationSpecificError::Code(ErrorCode::SignalRailUnavailable),
        OperationSpecificError::Reason(ReasonCode::SignalPlaintextForbidden),
    ],
    // ak.self.signal.stream.subscribe.v1
    &[OperationSpecificError::Code(
        ErrorCode::SignalRailUnavailable,
    )],
    // ak.self.signer_keys.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Code(ErrorCode::LimitExceeded),
    ],
    // ak.self.space.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.self.strand.read.list.v1
    &[
        OperationSpecificError::Code(ErrorCode::CursorExpired),
        OperationSpecificError::Code(ErrorCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidCursor),
    ],
    // ak.server.read.describe.v1
    &[],
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_operation_has_a_typed_error_mapping() {
        assert_eq!(
            ServiceOperationId::ALL.len(),
            OPERATION_SPECIFIC_ERRORS.len()
        );
        for (index, operation) in ServiceOperationId::ALL.iter().copied().enumerate() {
            assert_eq!(operation as usize, index);
            for error in operation.operation_specific_errors() {
                match error {
                    OperationSpecificError::Code(code) => {
                        assert!(ErrorCode::is_registered(code.as_str()))
                    }
                    OperationSpecificError::Reason(reason) => {
                        assert!(ReasonCode::is_registered(reason.as_str()))
                    }
                }
            }
        }
    }
}
