// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/operations-error-mapping.json
// Input: registry/contract-registry.json
// Input: registry/error-code-registry.json
// Entries: operations=195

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
        OperationSpecificError::Reason(ReasonCode::AppletRevoked),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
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
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Reason(ReasonCode::AppletNamespaceMismatch),
        OperationSpecificError::Reason(ReasonCode::QueueFull),
        OperationSpecificError::Reason(ReasonCode::InvalidMembershipTransition),
        OperationSpecificError::Reason(ReasonCode::AppletRevoked),
        OperationSpecificError::Reason(ReasonCode::ExternalRateLimited),
    ],
    // ak.edge.capture_blob.command.upload.v1
    &[
        OperationSpecificError::Reason(ReasonCode::MediaPermissionDenied),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::BlobQuotaExceeded),
        OperationSpecificError::Reason(ReasonCode::BlobDigestMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::RecordingArtifactPipelineBypassed),
        OperationSpecificError::Reason(ReasonCode::TranscriptionArtifactPipelineBypassed),
        OperationSpecificError::Reason(ReasonCode::RecordingConsentRequired),
        OperationSpecificError::Reason(ReasonCode::TranscriptionDenied),
        OperationSpecificError::Reason(ReasonCode::ServiceNotPlaintextVisible),
        OperationSpecificError::Reason(ReasonCode::PolicyRevoked),
    ],
    // ak.edge.push.command.notify.v1
    &[
        OperationSpecificError::Reason(ReasonCode::PushGatewayUnreachable),
        OperationSpecificError::Reason(ReasonCode::PushTargetUnknown),
        OperationSpecificError::Reason(ReasonCode::PushPayloadTooLarge),
        OperationSpecificError::Reason(ReasonCode::UnsupportedProfile),
        OperationSpecificError::Reason(ReasonCode::PushTokenUnknown),
        OperationSpecificError::Reason(ReasonCode::PushTokenInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.edge.push.device_registration.command.register.v1
    &[
        OperationSpecificError::Reason(ReasonCode::PushGatewayUnreachable),
        OperationSpecificError::Reason(ReasonCode::PushTokenInvalid),
        OperationSpecificError::Code(ErrorCode::CasConflict),
        OperationSpecificError::Reason(ReasonCode::PushRouteLimitExceeded),
    ],
    // ak.edge.push.device_registration.command.unregister.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::CasConflict),
    ],
    // ak.edge.push.registration.command.apply.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::PushTokenInvalid),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::Superseded),
    ],
    // ak.find.directory.read.describe.v1
    &[],
    // ak.find.directory.realm.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.find.directory.realm.read.search.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.gate.account.authentication_handoff.exchange.create.v1
    &[
        OperationSpecificError::Code(ErrorCode::SignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.command.logout.v1
    &[],
    // ak.gate.account.command.register.v1
    &[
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
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.gate.account.device_pairing.command.approve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.device_pairing.command.claim_code.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.device_pairing.command.create.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.gate.account.device_revoke_approval.command.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Reason(ReasonCode::ReauthenticationRequired),
    ],
    // ak.gate.account.erasure_request.command.create.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ReauthenticationRequired),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::ErasureRequestAlreadyPending),
        OperationSpecificError::Reason(ReasonCode::ErasureStatusTokenExpired),
    ],
    // ak.gate.account.erasure_request.command.recover.v1
    &[
        OperationSpecificError::Code(ErrorCode::Unauthenticated),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.gate.account.erasure_request.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::AuthExpired),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::ErasureStatusTokenExpired),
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
        OperationSpecificError::Reason(ReasonCode::DeviceGenerationFenced),
        OperationSpecificError::Reason(ReasonCode::DeviceReanchorAuthorizeMismatch),
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::ReauthenticationRequired),
    ],
    // ak.gate.account.recovery_policy_approval.command.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Reason(ReasonCode::ReauthenticationRequired),
    ],
    // ak.gate.account.session_grant.command.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::AudienceUnknown),
        OperationSpecificError::Reason(ReasonCode::PrincipalUnknown),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayExpired),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayTerminal),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayIndeterminate),
        OperationSpecificError::Reason(ReasonCode::VerificationMethodPrincipalMismatch),
        OperationSpecificError::Reason(ReasonCode::AgentPaused),
        OperationSpecificError::Reason(ReasonCode::AgentDeactivated),
        OperationSpecificError::Reason(ReasonCode::AgentKeyAuthorizationExpired),
        OperationSpecificError::Reason(ReasonCode::AgentKeyScopeReauthorizationRequired),
        OperationSpecificError::Reason(ReasonCode::AgentSessionScopeRefreshRequired),
        OperationSpecificError::Reason(ReasonCode::HumanApprovalRequired),
        OperationSpecificError::Reason(ReasonCode::AccountabilityGrantMissing),
        OperationSpecificError::Reason(ReasonCode::AgentRequestedScopeCommitmentInvalid),
        OperationSpecificError::Reason(ReasonCode::DeviceUnauthorized),
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::DeviceGenerationFenced),
        OperationSpecificError::Reason(ReasonCode::PolicyDenied),
        OperationSpecificError::Reason(ReasonCode::Superseded),
        OperationSpecificError::Reason(ReasonCode::PrincipalDeactivated),
    ],
    // ak.gate.account.session_grant.command.refresh.v1
    &[
        OperationSpecificError::Reason(ReasonCode::GrantAlreadyConsumed),
        OperationSpecificError::Reason(ReasonCode::SessionLoggedOut),
        OperationSpecificError::Reason(ReasonCode::AudienceMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayExpired),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayTerminal),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayIndeterminate),
        OperationSpecificError::Reason(ReasonCode::SessionGrantNotFound),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::DeviceGenerationFenced),
    ],
    // ak.gate.account.session_grant.command.revoke.v1
    &[
        OperationSpecificError::Reason(ReasonCode::SessionGrantNotFound),
        OperationSpecificError::Reason(ReasonCode::SessionRevokeSelectorConflict),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SessionGrantReplayIndeterminate),
    ],
    // ak.gate.station.endpoint_reconfirmation.command.exchange.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.open.device_pairing.read.resolve.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.open.device_pairing.read.status.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.open.invite_locator.read.resolve.v1
    &[],
    // ak.open.mimi.identifier.read.lookup.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
    ],
    // ak.open.mimi.provider_directory.resource.get.v1
    &[],
    // ak.open.principal.resolution.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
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
    // ak.peer.agent.action_request.command.settle.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::AgentRequestNotExpired),
    ],
    // ak.peer.applet.configuration.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::AppletRevoked),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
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
        OperationSpecificError::Reason(ReasonCode::FocusUnavailableForClient),
        OperationSpecificError::Reason(ReasonCode::SessionFocusNoSplitBrain),
        OperationSpecificError::Reason(ReasonCode::E2eeKeySourceUnauthorised),
        OperationSpecificError::Reason(ReasonCode::ParticipantIdUnrecognised),
        OperationSpecificError::Reason(ReasonCode::ParticipantBindingInvalid),
        OperationSpecificError::Reason(ReasonCode::CallParticipantRemoved),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::RecordingConsentRequired),
        OperationSpecificError::Reason(ReasonCode::TranscriptionDenied),
        OperationSpecificError::Reason(ReasonCode::MediaNegotiationTimeout),
        OperationSpecificError::Reason(ReasonCode::MediaPlaintextWarningRequired),
        OperationSpecificError::Reason(ReasonCode::PolicyRevoked),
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
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::OutgoingHigherPriorityRequestActive),
    ],
    // ak.peer.current_state.read.exact.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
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
        OperationSpecificError::Reason(ReasonCode::AppletE2eeJoinUnauthorized),
        OperationSpecificError::Reason(ReasonCode::ApprovalCarrierUnregistered),
        OperationSpecificError::Reason(ReasonCode::ApprovalNonceReused),
        OperationSpecificError::Reason(ReasonCode::ApprovalRequired),
        OperationSpecificError::Reason(ReasonCode::AuthorityRegrantDenied),
        OperationSpecificError::Reason(ReasonCode::BackupRevisionStale),
        OperationSpecificError::Reason(ReasonCode::CallAlreadyAnswered),
        OperationSpecificError::Code(ErrorCode::ClaimRequired),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Reason(ReasonCode::DeviceGenerationFenced),
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::DeviceUnauthorized),
        OperationSpecificError::Reason(ReasonCode::DidMethodSuccessorInvalid),
        OperationSpecificError::Reason(ReasonCode::DigestMismatch),
        OperationSpecificError::Reason(ReasonCode::DirectConversationFoundingUnitInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationPairMaterializationConflict),
        OperationSpecificError::Reason(ReasonCode::DirectConversationSlotAlreadyCommitted),
        OperationSpecificError::Reason(ReasonCode::DiscussionTrackDisabled),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::EpochMismatch),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::HistoricalDidEvidenceInvalid),
        OperationSpecificError::Reason(ReasonCode::HistoryNotVisible),
        OperationSpecificError::Reason(ReasonCode::InvalidMembershipTransition),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::PolicyRevisionRollback),
        OperationSpecificError::Reason(ReasonCode::Quarantine),
        OperationSpecificError::Code(ErrorCode::QuotaExceeded),
        OperationSpecificError::Reason(ReasonCode::RealmFrozen),
        OperationSpecificError::Reason(ReasonCode::RecordingDenied),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::SpaceParentCycle),
        OperationSpecificError::Reason(ReasonCode::RedactionPreserveNotStrictSubset),
        OperationSpecificError::Reason(ReasonCode::SupersededSeriesLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::TrackDisabled),
        OperationSpecificError::Reason(ReasonCode::UnknownEventKind),
        OperationSpecificError::Reason(ReasonCode::UnsupportedFeature),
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
        OperationSpecificError::Reason(ReasonCode::AgentGrantExceedsKeyScope),
        OperationSpecificError::Reason(ReasonCode::AgentParticipationCeilingUnresolved),
        OperationSpecificError::Reason(ReasonCode::CalendarTzdbMismatch),
        OperationSpecificError::Reason(ReasonCode::ChallengeProofInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationParticipantAuthorityDenied),
        OperationSpecificError::Reason(ReasonCode::RealmAliasAuthorityMismatch),
        OperationSpecificError::Reason(ReasonCode::SelectorTooComplex),
        OperationSpecificError::Reason(ReasonCode::UnsupportedSignatureAlgorithm),
        OperationSpecificError::Reason(ReasonCode::AgentRequestAlreadyApproved),
        OperationSpecificError::Reason(ReasonCode::AgentRequestTerminalClosed),
        OperationSpecificError::Reason(ReasonCode::MlsJoinGrantRequired),
        OperationSpecificError::Reason(ReasonCode::MlsJoinGrantNotApplicable),
        OperationSpecificError::Reason(ReasonCode::RecordingStateTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::ScopeRefMismatch),
        OperationSpecificError::Reason(ReasonCode::UnknownField),
        OperationSpecificError::Reason(ReasonCode::EventIdDigestMismatch),
        OperationSpecificError::Reason(ReasonCode::ObjectIdNotEventDerived),
        OperationSpecificError::Reason(ReasonCode::RealmIdNotEventDerived),
        OperationSpecificError::Reason(ReasonCode::PatchPathInvalid),
        OperationSpecificError::Reason(ReasonCode::PatchPathReducerManaged),
        OperationSpecificError::Reason(ReasonCode::PatchUnsetRedactableField),
        OperationSpecificError::Reason(ReasonCode::RedactionPreserveInvalidPath),
        OperationSpecificError::Reason(ReasonCode::SpaceNotActive),
        OperationSpecificError::Reason(ReasonCode::SpaceNotArchived),
        OperationSpecificError::Reason(ReasonCode::SpaceAlreadyTerminal),
        OperationSpecificError::Reason(ReasonCode::SpaceHasLiveDependents),
        OperationSpecificError::Reason(ReasonCode::StrandNotActive),
        OperationSpecificError::Reason(ReasonCode::StrandNotArchived),
        OperationSpecificError::Reason(ReasonCode::StrandAlreadyTerminal),
        OperationSpecificError::Reason(ReasonCode::PollAlreadyClosed),
        OperationSpecificError::Reason(ReasonCode::PollImmutableFieldModified),
        OperationSpecificError::Reason(ReasonCode::AeadNonceCounterReplay),
        OperationSpecificError::Reason(ReasonCode::AgentParticipationCeilingWiden),
        OperationSpecificError::Reason(ReasonCode::AgentPcrGenesisDeclarationMissing),
        OperationSpecificError::Reason(ReasonCode::AgentReplyNotPermitted),
        OperationSpecificError::Reason(ReasonCode::ApprovalAlreadyConsumed),
        OperationSpecificError::Reason(ReasonCode::AuthorityExpiryWidening),
        OperationSpecificError::Reason(ReasonCode::CalendarActivationMismatch),
        OperationSpecificError::Reason(ReasonCode::CalendarEventCancelled),
        OperationSpecificError::Reason(ReasonCode::CalendarScheduleUnavailable),
        OperationSpecificError::Reason(ReasonCode::CallStateTerminal),
        OperationSpecificError::Reason(ReasonCode::CallStateTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::CborBoundsInvalid),
        OperationSpecificError::Reason(ReasonCode::CborNotDeterministic),
        OperationSpecificError::Reason(ReasonCode::ChallengeFailed),
        OperationSpecificError::Reason(ReasonCode::ClaimInvalid),
        OperationSpecificError::Reason(ReasonCode::CrossRealmStructuralRelation),
        OperationSpecificError::Reason(ReasonCode::DirectConversationBindingInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationInviteForbidden),
        OperationSpecificError::Reason(ReasonCode::DirectConversationMemberCountInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationRootMaskViolation),
        OperationSpecificError::Reason(ReasonCode::DirectConversationSpaceForbidden),
        OperationSpecificError::Reason(ReasonCode::DirectConversationTerminalForbidden),
        OperationSpecificError::Reason(ReasonCode::DirectConversationThirdPartyMemberForbidden),
        OperationSpecificError::Reason(ReasonCode::EffectiveScopeReducerManaged),
        OperationSpecificError::Reason(ReasonCode::GateCheckFailed),
        OperationSpecificError::Reason(ReasonCode::GovernanceBindingMismatch),
        OperationSpecificError::Reason(ReasonCode::GrantExceedsIssuerAuthority),
        OperationSpecificError::Reason(ReasonCode::GrantRelinquishNotSubject),
        OperationSpecificError::Reason(ReasonCode::GrantValidityWindowEmpty),
        OperationSpecificError::Reason(ReasonCode::InviteAlreadyTerminal),
        OperationSpecificError::Reason(ReasonCode::InviteDirectedInviteeMismatch),
        OperationSpecificError::Reason(ReasonCode::InviteLiveTargetOccupied),
        OperationSpecificError::Reason(ReasonCode::JoinPolicyDuplicateGateId),
        OperationSpecificError::Reason(ReasonCode::JoinRulePolicyMismatch),
        OperationSpecificError::Reason(ReasonCode::MediaNegotiationTimeout),
        OperationSpecificError::Reason(ReasonCode::MemberIdentityProofInvalid),
        OperationSpecificError::Reason(ReasonCode::MemberIdentityStateMismatch),
        OperationSpecificError::Reason(ReasonCode::MemberIdentityUnknownSegment),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingMigrationProofInvalid),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingStatusTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::MlsActivationIrreversible),
        OperationSpecificError::Reason(ReasonCode::MlsActivationRequired),
        OperationSpecificError::Reason(ReasonCode::ModerationControlSplit),
        OperationSpecificError::Reason(ReasonCode::ModerationStateConflict),
        OperationSpecificError::Reason(ReasonCode::NotMember),
        OperationSpecificError::Reason(ReasonCode::PinTargetNotPinned),
        OperationSpecificError::Reason(ReasonCode::PolicyRevisionGap),
        OperationSpecificError::Reason(ReasonCode::PolicyRevoked),
        OperationSpecificError::Reason(ReasonCode::PollCloseRedactionForbidden),
        OperationSpecificError::Reason(ReasonCode::PrincipalControlEventKindForbidden),
        OperationSpecificError::Reason(ReasonCode::Quarantined),
        OperationSpecificError::Reason(ReasonCode::RankRebalanceNotNeeded),
        OperationSpecificError::Reason(ReasonCode::RankRebalanceStaleSnapshot),
        OperationSpecificError::Reason(ReasonCode::RealmAuthorityRootConflict),
        OperationSpecificError::Reason(ReasonCode::RealmLinkInvalidTransition),
        OperationSpecificError::Reason(ReasonCode::RealmLinkSelfReference),
        OperationSpecificError::Reason(ReasonCode::RealmOrganizationAuthorizationInvalid),
        OperationSpecificError::Reason(ReasonCode::RealmOrganizationExpired),
        OperationSpecificError::Reason(ReasonCode::ReducerProjectionFailed),
        OperationSpecificError::Reason(ReasonCode::RelationKindContainsDerived),
        OperationSpecificError::Reason(ReasonCode::RelationKindWatchesDerived),
        OperationSpecificError::Reason(ReasonCode::RelationReplaceCrossRealmForbidden),
        OperationSpecificError::Reason(ReasonCode::RelationReplaceSameTarget),
        OperationSpecificError::Reason(ReasonCode::RsvpBasisMalformed),
        OperationSpecificError::Reason(ReasonCode::RsvpOccurrenceNotCanonical),
        OperationSpecificError::Reason(ReasonCode::SelectorActorWildcardForbidden),
        OperationSpecificError::Reason(ReasonCode::SessionFocusAlreadyCommitted),
        OperationSpecificError::Reason(ReasonCode::SpaceParentMismatch),
        OperationSpecificError::Reason(ReasonCode::SpaceParentUnreadable),
        OperationSpecificError::Reason(ReasonCode::SpaceRealmMismatch),
        OperationSpecificError::Reason(ReasonCode::StructureDepthExceeded),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
        OperationSpecificError::Reason(ReasonCode::UnresolvedBasis),
        OperationSpecificError::Reason(ReasonCode::UnsupportedDigestAlgorithm),
        OperationSpecificError::Reason(ReasonCode::WelcomeCapabilityMismatch),
        OperationSpecificError::Reason(ReasonCode::WitnessDisagreement),
    ],
    // ak.peer.invites.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::ContactScopeStale),
        OperationSpecificError::Reason(ReasonCode::ContactLineageConflict),
    ],
    // ak.peer.keys.keypackage_claim.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.peer.keys.keypackages.command.claim.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::KeypackageClaimRateLimited),
        OperationSpecificError::Reason(ReasonCode::LastResortNotSupported),
        OperationSpecificError::Reason(ReasonCode::LastResortRealmAffinityViolation),
        OperationSpecificError::Reason(ReasonCode::LastResortRotationRequired),
        OperationSpecificError::Reason(ReasonCode::PrincipalDeactivated),
        OperationSpecificError::Reason(ReasonCode::UnsupportedCiphersuite),
    ],
    // ak.peer.keys.read.lookup.v1
    &[],
    // ak.peer.mimi.consent.command.request.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
    ],
    // ak.peer.mimi.consent.command.update.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.peer.mimi.key_material.exchange.request.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.peer.mimi.media.command.proxy_download.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::EgressPolicyDenied),
    ],
    // ak.peer.mimi.message.command.submit.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::MimiE2eeBoundaryUnmarked),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Reason(ReasonCode::MimiGovernanceBindingMismatch),
        OperationSpecificError::Reason(ReasonCode::MimiGovernanceBindingMissing),
        OperationSpecificError::Reason(ReasonCode::MimiObserverWriteForbidden),
        OperationSpecificError::Reason(ReasonCode::MimiPolicyRevisionMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::Quarantined),
    ],
    // ak.peer.mimi.strand.command.notify.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
    ],
    // ak.peer.mimi.strand.command.update.v1
    &[
        OperationSpecificError::Reason(ReasonCode::HttpSignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::HttpSignatureRequired),
        OperationSpecificError::Reason(ReasonCode::MimiDraftUnsupported),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingEventInvalid),
        OperationSpecificError::Reason(ReasonCode::SignatureWindowInvalid),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::MimiGovernanceBindingMismatch),
        OperationSpecificError::Reason(ReasonCode::MimiGovernanceBindingMissing),
        OperationSpecificError::Reason(ReasonCode::MimiPolicyRevisionMismatch),
        OperationSpecificError::Reason(ReasonCode::MimiRoomStateIncompatible),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingMigrationProofInvalid),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingStatusTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::Quarantined),
    ],
    // ak.peer.mls.claim_finality.read.resolve.v1
    &[],
    // ak.peer.mls.first_leaf.command.reconcile.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ClaimFailed),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.peer.mls.group_state_material.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Reason(ReasonCode::DigestMismatch),
        OperationSpecificError::Reason(ReasonCode::StateMismatch),
        OperationSpecificError::Reason(ReasonCode::LimitExceeded),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::EpochUpdateRequired),
    ],
    // ak.peer.mls.recovery_scope.command.reconcile.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::CensusPageMissing),
        OperationSpecificError::Code(ErrorCode::RateLimited),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Reason(ReasonCode::CensusStagingCapacityExceeded),
    ],
    // ak.peer.mls.removal_target.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.mls.roster_authority.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.realm_actor.material.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.peer.realm_authority.command.handoff.v1
    &[OperationSpecificError::Code(ErrorCode::FailedPrecondition)],
    // ak.peer.realm_join.read.bootstrap.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::UnsupportedFeature),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Reason(ReasonCode::LimitExceeded),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::RateLimited),
    ],
    // ak.peer.realm_join.read.preview.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
    ],
    // ak.peer.signal.command.relay.v1
    &[],
    // ak.root.identity.did_operation.command.submit.v1
    &[
        OperationSpecificError::Reason(ReasonCode::UnsupportedDidMethod),
        OperationSpecificError::Reason(ReasonCode::DidAlreadyExists),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::HandleHolderAcceptanceMissing),
        OperationSpecificError::Reason(ReasonCode::HandleHomographForbidden),
        OperationSpecificError::Reason(ReasonCode::ServicePrerotationInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhCacheTooStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.document.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CurrentDidAuthorityUnavailable),
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::DidRevoked),
        OperationSpecificError::Reason(ReasonCode::UnsupportedDidMethod),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.log.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::UnsupportedDidMethod),
    ],
    // ak.root.identity.organization_registration.command.ensure.v1
    &[
        OperationSpecificError::Reason(ReasonCode::OrganizationRegistrationChallengeInvalid),
        OperationSpecificError::Reason(ReasonCode::OrganizationRegistrationControlProofInvalid),
        OperationSpecificError::Reason(ReasonCode::OrganizationRegistrationQuorumNotMet),
        OperationSpecificError::Reason(ReasonCode::UnsupportedOrganizationRegistrationScope),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::OrganizationRegistrationRevoked),
        OperationSpecificError::Reason(ReasonCode::OrganizationRegistrationStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.organization_registration.command.prepare.v1
    &[
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::UnsupportedOrganizationRegistrationScope),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.organization_registration.command.revoke.v1
    &[
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.organization_registration.resource.get.v1
    &[OperationSpecificError::Reason(ReasonCode::DidNotFound)],
    // ak.root.identity.read.describe.v1
    &[],
    // ak.root.identity.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CurrentDidAuthorityUnavailable),
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::DidRevoked),
        OperationSpecificError::Reason(ReasonCode::UnsupportedDidMethod),
        OperationSpecificError::Reason(ReasonCode::WebvhCacheTooStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.receipt.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.root.identity.service_registration.command.ensure.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ServiceIdentityProviderUnavailable),
        OperationSpecificError::Reason(ReasonCode::ServiceRegistrationDenied),
        OperationSpecificError::Reason(ReasonCode::ServiceIdentityConflict),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.root.identity.service_registration.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ServiceIdentityProviderUnavailable),
        OperationSpecificError::Reason(ReasonCode::DidNotFound),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.self.account.current_principal.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Reason(ReasonCode::LimitExceeded),
    ],
    // ak.self.account.read.viewer.v1
    &[OperationSpecificError::Reason(
        ReasonCode::SourceRefsUnverifiable,
    )],
    // ak.self.account.stream.subscribe.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::RevisionStale),
        OperationSpecificError::Reason(ReasonCode::StreamDropped),
        OperationSpecificError::Code(ErrorCode::StreamResyncRequired),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.account_data.entry.command.dismiss.v1
    &[OperationSpecificError::Code(ErrorCode::CasConflict)],
    // ak.self.account_data.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.account_data.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.actor_private_events.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::CasConflict),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::PolicyViolation),
        OperationSpecificError::Code(ErrorCode::RateLimited),
        OperationSpecificError::Reason(ReasonCode::PushRouteRegistrationRateLimited),
        OperationSpecificError::Reason(ReasonCode::AccountDataKeyNotBackedUp),
        OperationSpecificError::Reason(ReasonCode::PushRouteLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::PushRouteInlineRegistrationRequired),
        OperationSpecificError::Reason(ReasonCode::AeadNonceCounterReplay),
        OperationSpecificError::Reason(ReasonCode::RecoveryRequired),
        OperationSpecificError::Reason(ReasonCode::UnknownField),
    ],
    // ak.self.actor_profile.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::ProfileUnavailable),
    ],
    // ak.self.agent.action_request.command.settle.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::AgentRequestNotExpired),
    ],
    // ak.self.agent.action_request.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.agent.command.provision.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::AccountabilityGrantMissing),
        OperationSpecificError::Reason(ReasonCode::AgentRequestedScopeCommitmentInvalid),
        OperationSpecificError::Reason(ReasonCode::AgentKeyScopeReauthorizationRequired),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::AgentPcrGenesisDeclarationConflict),
        OperationSpecificError::Reason(ReasonCode::AgentProvisioningAlreadyDeclared),
        OperationSpecificError::Reason(ReasonCode::AgentGrantExceedsKeyScope),
    ],
    // ak.self.agent.participation.resource.get.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.agent.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.agent.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.applet.command.install.v1
    &[
        OperationSpecificError::Reason(ReasonCode::AppletE2eeJoinUnauthorized),
        OperationSpecificError::Reason(ReasonCode::AppletInstallPlanMismatch),
        OperationSpecificError::Reason(ReasonCode::AppletNamespaceConflict),
        OperationSpecificError::Reason(ReasonCode::AppletNamespacePatternInvalid),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationEpochEvidenceDeactivated),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Reason(ReasonCode::ApprovalCarrierUnregistered),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.self.applet.command.revoke.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::AppletRevoked),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.applet.configuration.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::AppletRevoked),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
    ],
    // ak.self.applet.install.read.preview.v1
    &[
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationEpochEvidenceDeactivated),
        OperationSpecificError::Reason(ReasonCode::AppletNamespacePatternInvalid),
        OperationSpecificError::Reason(ReasonCode::AppletNamespaceConflict),
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessParameterMalformed),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofInvalid),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessThresholdNotMet),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessProofsUnavailable),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessEvidenceStale),
        OperationSpecificError::Reason(ReasonCode::WebvhWitnessControllingOrganizationUnverified),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.self.applet.revoke.read.preview.v1
    &[
        OperationSpecificError::Reason(ReasonCode::AppletRegistrationUnauthorized),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
    ],
    // ak.self.authz.effective_grant.read.resolve.v1
    &[],
    // ak.self.blob.command.presign.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::BlobExpired),
        OperationSpecificError::Reason(ReasonCode::BlobPresignInvalid),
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
        OperationSpecificError::Reason(ReasonCode::BlobQuotaExceeded),
        OperationSpecificError::Reason(ReasonCode::UnsupportedMediaPolicy),
        OperationSpecificError::Reason(ReasonCode::BlobDigestMismatch),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::SegmentBoundsInvalid),
        OperationSpecificError::Reason(ReasonCode::SegmentReplay),
        OperationSpecificError::Reason(ReasonCode::SegmentSequenceInvalid),
        OperationSpecificError::Reason(ReasonCode::SegmentStreamTruncated),
        OperationSpecificError::Reason(ReasonCode::UnsupportedAttachmentScheme),
    ],
    // ak.self.blob.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::BlobExpired),
        OperationSpecificError::Reason(ReasonCode::BlobPresignInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::RevisionStale),
    ],
    // ak.self.blob.resource.head.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::BlobExpired),
        OperationSpecificError::Reason(ReasonCode::BlobPresignInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::RevisionStale),
    ],
    // ak.self.call.ice_configuration.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::IceConfigDenied),
        OperationSpecificError::Reason(ReasonCode::TurnCredentialExpired),
        OperationSpecificError::Reason(ReasonCode::MediaServiceBindingUncovered),
    ],
    // ak.self.call.invitation.command.send.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CallModerationUnauthorised),
        OperationSpecificError::Reason(ReasonCode::CallParticipantRemoved),
    ],
    // ak.self.call.media_token.exchange.issue.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CallExpired),
        OperationSpecificError::Reason(ReasonCode::CallNotFound),
        OperationSpecificError::Reason(ReasonCode::FocusMismatch),
        OperationSpecificError::Reason(ReasonCode::MediaPermissionDenied),
        OperationSpecificError::Reason(ReasonCode::MediaPlaintextServiceNotAuthorised),
        OperationSpecificError::Reason(ReasonCode::MediaServiceFociRequired),
        OperationSpecificError::Reason(ReasonCode::MlsGovernanceBindingStale),
        OperationSpecificError::Reason(ReasonCode::SfuNotAllowed),
        OperationSpecificError::Reason(ReasonCode::TokenIssuerUnauthorised),
        OperationSpecificError::Reason(ReasonCode::UnknownFocusType),
        OperationSpecificError::Reason(ReasonCode::FocusUnavailableForClient),
        OperationSpecificError::Reason(ReasonCode::SessionFocusNoSplitBrain),
        OperationSpecificError::Reason(ReasonCode::E2eeKeySourceUnauthorised),
        OperationSpecificError::Reason(ReasonCode::ParticipantIdUnrecognised),
        OperationSpecificError::Reason(ReasonCode::ParticipantBindingInvalid),
        OperationSpecificError::Reason(ReasonCode::CallParticipantRemoved),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::RecordingConsentRequired),
        OperationSpecificError::Reason(ReasonCode::TranscriptionDenied),
        OperationSpecificError::Reason(ReasonCode::MediaNegotiationTimeout),
        OperationSpecificError::Reason(ReasonCode::MediaPlaintextWarningRequired),
        OperationSpecificError::Reason(ReasonCode::PolicyRevoked),
    ],
    // ak.self.committed_event.delivery_status.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.committed_event.read.scan.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.committed_event.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.committed_event.stream.subscribe.v1
    &[
        OperationSpecificError::Reason(ReasonCode::StreamDropped),
        OperationSpecificError::Code(ErrorCode::StreamResyncRequired),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.consent.command.request.v1
    &[OperationSpecificError::Code(ErrorCode::DuplicateConflict)],
    // ak.self.consent.read.current.v1
    &[],
    // ak.self.consent.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.contact.command.reject.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.contact.command.request.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.contact.command.respond.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.contact.command.tombstone.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::SourceRefsUnverifiable),
        OperationSpecificError::Reason(ReasonCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.contact.prestate.read.resolve.v1
    &[],
    // ak.self.contact.read.list.v1
    &[OperationSpecificError::Reason(ReasonCode::CursorInvalid)],
    // ak.self.contact.scope.command.update.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ContactLineageConflict),
        OperationSpecificError::Reason(ReasonCode::ContactScopeStale),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.current_state.read.exact.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
    ],
    // ak.self.device_messages.command.ack.v1
    &[OperationSpecificError::Reason(ReasonCode::InvalidAckToken)],
    // ak.self.device_messages.command.send.v1
    &[
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::QuotaExceeded),
        OperationSpecificError::Reason(ReasonCode::DeviceMessageIdConflict),
    ],
    // ak.self.device_messages.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.direct_conversation.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::DirectConversationUnavailable),
        OperationSpecificError::Reason(ReasonCode::Quarantined),
    ],
    // ak.self.endpoint_reconfirmation.command.register.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.events.command.submit.v1
    &[
        OperationSpecificError::Reason(ReasonCode::AppletE2eeJoinUnauthorized),
        OperationSpecificError::Reason(ReasonCode::ApprovalCarrierUnregistered),
        OperationSpecificError::Reason(ReasonCode::ApprovalNonceReused),
        OperationSpecificError::Reason(ReasonCode::ApprovalRequired),
        OperationSpecificError::Reason(ReasonCode::AuthorityRegrantDenied),
        OperationSpecificError::Reason(ReasonCode::AvatarBlobRefInvalid),
        OperationSpecificError::Reason(ReasonCode::BackupRevisionStale),
        OperationSpecificError::Reason(ReasonCode::CallAlreadyAnswered),
        OperationSpecificError::Code(ErrorCode::ClaimRequired),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Reason(ReasonCode::DeviceGenerationFenced),
        OperationSpecificError::Reason(ReasonCode::DeviceRevoked),
        OperationSpecificError::Reason(ReasonCode::DeviceUnauthorized),
        OperationSpecificError::Reason(ReasonCode::DidMethodSuccessorInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationFoundingUnitInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationSlotAlreadyCommitted),
        OperationSpecificError::Reason(ReasonCode::DiscussionTrackDisabled),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::EpochMismatch),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
        OperationSpecificError::Reason(ReasonCode::InvalidMembershipTransition),
        OperationSpecificError::Reason(ReasonCode::PolicyRevisionRollback),
        OperationSpecificError::Reason(ReasonCode::ProofInvalid),
        OperationSpecificError::Reason(ReasonCode::Quarantine),
        OperationSpecificError::Code(ErrorCode::QuotaExceeded),
        OperationSpecificError::Reason(ReasonCode::RealmFrozen),
        OperationSpecificError::Reason(ReasonCode::RecordingDenied),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyGenesisNotV1),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicySupersedesInvalid),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyRevisionNotMonotonic),
        OperationSpecificError::Reason(ReasonCode::RecoveryPrincipalIsolation),
        OperationSpecificError::Reason(ReasonCode::RecoveryProofKindUnknown),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::SnapshotCapacityExceeded),
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::SpaceParentCycle),
        OperationSpecificError::Reason(ReasonCode::RedactionPreserveNotStrictSubset),
        OperationSpecificError::Reason(ReasonCode::SupersededSeriesLimitExceeded),
        OperationSpecificError::Reason(ReasonCode::TrackDisabled),
        OperationSpecificError::Reason(ReasonCode::UnknownEventKind),
        OperationSpecificError::Reason(ReasonCode::UnsupportedProfilePatchPath),
        OperationSpecificError::Reason(ReasonCode::UnsupportedFeature),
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
        OperationSpecificError::Reason(ReasonCode::AuthoringRequestExpired),
        OperationSpecificError::Reason(ReasonCode::AccountGenerationEquivocation),
        OperationSpecificError::Reason(ReasonCode::EndpointDelegationParentRevoked),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyEquivocation),
        OperationSpecificError::Reason(ReasonCode::EndpointAuthorizationInvalid),
        OperationSpecificError::Reason(ReasonCode::AgentGrantExceedsKeyScope),
        OperationSpecificError::Reason(ReasonCode::AgentParticipationCeilingUnresolved),
        OperationSpecificError::Reason(ReasonCode::CalendarTzdbMismatch),
        OperationSpecificError::Reason(ReasonCode::ChallengeProofInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationParticipantAuthorityDenied),
        OperationSpecificError::Reason(ReasonCode::RealmAliasAuthorityMismatch),
        OperationSpecificError::Reason(ReasonCode::SelectorTooComplex),
        OperationSpecificError::Reason(ReasonCode::ServiceNotPlaintextVisible),
        OperationSpecificError::Reason(ReasonCode::UnsupportedSignatureAlgorithm),
        OperationSpecificError::Reason(ReasonCode::AgentRequestAlreadyApproved),
        OperationSpecificError::Reason(ReasonCode::AgentRequestTerminalClosed),
        OperationSpecificError::Reason(ReasonCode::MlsJoinGrantRequired),
        OperationSpecificError::Reason(ReasonCode::MlsJoinGrantNotApplicable),
        OperationSpecificError::Reason(ReasonCode::RecordingStateTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::ScopeRefMismatch),
        OperationSpecificError::Reason(ReasonCode::UnknownField),
        OperationSpecificError::Reason(ReasonCode::EventIdDigestMismatch),
        OperationSpecificError::Reason(ReasonCode::ObjectIdNotEventDerived),
        OperationSpecificError::Reason(ReasonCode::RealmIdNotEventDerived),
        OperationSpecificError::Reason(ReasonCode::PatchPathInvalid),
        OperationSpecificError::Reason(ReasonCode::PatchPathReducerManaged),
        OperationSpecificError::Reason(ReasonCode::PatchUnsetRedactableField),
        OperationSpecificError::Reason(ReasonCode::RedactionPreserveInvalidPath),
        OperationSpecificError::Reason(ReasonCode::SpaceNotActive),
        OperationSpecificError::Reason(ReasonCode::SpaceNotArchived),
        OperationSpecificError::Reason(ReasonCode::SpaceAlreadyTerminal),
        OperationSpecificError::Reason(ReasonCode::SpaceHasLiveDependents),
        OperationSpecificError::Reason(ReasonCode::StrandNotActive),
        OperationSpecificError::Reason(ReasonCode::StrandNotArchived),
        OperationSpecificError::Reason(ReasonCode::StrandAlreadyTerminal),
        OperationSpecificError::Reason(ReasonCode::PollAlreadyClosed),
        OperationSpecificError::Reason(ReasonCode::PollImmutableFieldModified),
        OperationSpecificError::Reason(ReasonCode::AeadNonceCounterReplay),
        OperationSpecificError::Reason(ReasonCode::AgentParticipationCeilingWiden),
        OperationSpecificError::Reason(ReasonCode::AgentPcrGenesisDeclarationMissing),
        OperationSpecificError::Reason(ReasonCode::AgentReplyNotPermitted),
        OperationSpecificError::Reason(ReasonCode::ApprovalAlreadyConsumed),
        OperationSpecificError::Reason(ReasonCode::AuthorityExpiryWidening),
        OperationSpecificError::Reason(ReasonCode::CalendarActivationMismatch),
        OperationSpecificError::Reason(ReasonCode::CalendarEventCancelled),
        OperationSpecificError::Reason(ReasonCode::CalendarScheduleUnavailable),
        OperationSpecificError::Reason(ReasonCode::CallStateTerminal),
        OperationSpecificError::Reason(ReasonCode::CallStateTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::CborBoundsInvalid),
        OperationSpecificError::Reason(ReasonCode::CborNotDeterministic),
        OperationSpecificError::Reason(ReasonCode::ChallengeFailed),
        OperationSpecificError::Reason(ReasonCode::ClaimInvalid),
        OperationSpecificError::Reason(ReasonCode::CrossRealmStructuralRelation),
        OperationSpecificError::Reason(ReasonCode::DirectConversationBindingInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationInviteForbidden),
        OperationSpecificError::Reason(ReasonCode::DirectConversationMemberCountInvalid),
        OperationSpecificError::Reason(ReasonCode::DirectConversationRootMaskViolation),
        OperationSpecificError::Reason(ReasonCode::DirectConversationSpaceForbidden),
        OperationSpecificError::Reason(ReasonCode::DirectConversationTerminalForbidden),
        OperationSpecificError::Reason(ReasonCode::DirectConversationThirdPartyMemberForbidden),
        OperationSpecificError::Reason(ReasonCode::EffectiveScopeReducerManaged),
        OperationSpecificError::Reason(ReasonCode::GateCheckFailed),
        OperationSpecificError::Reason(ReasonCode::GovernanceBindingMismatch),
        OperationSpecificError::Reason(ReasonCode::GrantExceedsIssuerAuthority),
        OperationSpecificError::Reason(ReasonCode::GrantRelinquishNotSubject),
        OperationSpecificError::Reason(ReasonCode::GrantValidityWindowEmpty),
        OperationSpecificError::Reason(ReasonCode::InviteAlreadyTerminal),
        OperationSpecificError::Reason(ReasonCode::InviteDirectedInviteeMismatch),
        OperationSpecificError::Reason(ReasonCode::InviteLiveTargetOccupied),
        OperationSpecificError::Reason(ReasonCode::JoinPolicyDuplicateGateId),
        OperationSpecificError::Reason(ReasonCode::JoinRulePolicyMismatch),
        OperationSpecificError::Reason(ReasonCode::MediaNegotiationTimeout),
        OperationSpecificError::Reason(ReasonCode::MemberIdentityProofInvalid),
        OperationSpecificError::Reason(ReasonCode::MemberIdentityStateMismatch),
        OperationSpecificError::Reason(ReasonCode::MemberIdentityUnknownSegment),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingMigrationProofInvalid),
        OperationSpecificError::Reason(ReasonCode::MimiRoomBindingStatusTransitionInvalid),
        OperationSpecificError::Reason(ReasonCode::MlsActivationIrreversible),
        OperationSpecificError::Reason(ReasonCode::MlsActivationRequired),
        OperationSpecificError::Reason(ReasonCode::ModerationControlSplit),
        OperationSpecificError::Reason(ReasonCode::ModerationStateConflict),
        OperationSpecificError::Reason(ReasonCode::NotMember),
        OperationSpecificError::Reason(ReasonCode::PinTargetNotPinned),
        OperationSpecificError::Reason(ReasonCode::PolicyRevisionGap),
        OperationSpecificError::Reason(ReasonCode::PolicyRevoked),
        OperationSpecificError::Reason(ReasonCode::PollCloseRedactionForbidden),
        OperationSpecificError::Reason(ReasonCode::PrincipalControlEventKindForbidden),
        OperationSpecificError::Reason(ReasonCode::Quarantined),
        OperationSpecificError::Reason(ReasonCode::RankRebalanceNotNeeded),
        OperationSpecificError::Reason(ReasonCode::RankRebalanceStaleSnapshot),
        OperationSpecificError::Reason(ReasonCode::RealmAuthorityRootConflict),
        OperationSpecificError::Reason(ReasonCode::RealmLinkInvalidTransition),
        OperationSpecificError::Reason(ReasonCode::RealmLinkSelfReference),
        OperationSpecificError::Reason(ReasonCode::RealmOrganizationAuthorizationInvalid),
        OperationSpecificError::Reason(ReasonCode::RealmOrganizationExpired),
        OperationSpecificError::Reason(ReasonCode::ReducerProjectionFailed),
        OperationSpecificError::Reason(ReasonCode::RelationKindContainsDerived),
        OperationSpecificError::Reason(ReasonCode::RelationKindWatchesDerived),
        OperationSpecificError::Reason(ReasonCode::RelationReplaceCrossRealmForbidden),
        OperationSpecificError::Reason(ReasonCode::RelationReplaceSameTarget),
        OperationSpecificError::Reason(ReasonCode::RsvpBasisMalformed),
        OperationSpecificError::Reason(ReasonCode::RsvpOccurrenceNotCanonical),
        OperationSpecificError::Reason(ReasonCode::SelectorActorWildcardForbidden),
        OperationSpecificError::Reason(ReasonCode::SessionFocusAlreadyCommitted),
        OperationSpecificError::Reason(ReasonCode::SpaceParentMismatch),
        OperationSpecificError::Reason(ReasonCode::SpaceParentUnreadable),
        OperationSpecificError::Reason(ReasonCode::SpaceRealmMismatch),
        OperationSpecificError::Reason(ReasonCode::StructureDepthExceeded),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
        OperationSpecificError::Reason(ReasonCode::UnresolvedBasis),
        OperationSpecificError::Reason(ReasonCode::UnsupportedDigestAlgorithm),
        OperationSpecificError::Reason(ReasonCode::WelcomeCapabilityMismatch),
        OperationSpecificError::Reason(ReasonCode::WitnessDisagreement),
        OperationSpecificError::Reason(ReasonCode::DigestMismatch),
    ],
    // ak.self.identity.resolution_audit.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ParamInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::ResolutionHistoryAncestorUnknown),
    ],
    // ak.self.invite_locator.command.issue.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::RateLimited),
    ],
    // ak.self.invite_locator.command.revoke.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.invite_locator.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.invite_receive_policy.resource.get.v1
    &[],
    // ak.self.invite_receive_policy.resource.replace.v1
    &[],
    // ak.self.invites.command.dispatch.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.keys.backup.command.erase.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::ChallengeExpired),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::BackupDeleteBreaksLiveKeyCoverage),
        OperationSpecificError::Reason(ReasonCode::BackupSupersededByReplacement),
    ],
    // ak.self.keys.backup.command.unlock.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RecoveryEvidenceUnbound),
        OperationSpecificError::Reason(ReasonCode::BackupRevisionStale),
        OperationSpecificError::Reason(ReasonCode::SeriesChainBroken),
        OperationSpecificError::Code(ErrorCode::SignatureInvalid),
        OperationSpecificError::Reason(ReasonCode::UntrustedBackupSignature),
        OperationSpecificError::Reason(ReasonCode::TestSigningMaterialDenied),
    ],
    // ak.self.keys.backup.delete_challenge.command.issue.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.keys.backup.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::LimitExceeded),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.keys.backup.resource.replace.v1
    &[
        OperationSpecificError::Reason(ReasonCode::KeyBackupWireSchemaRequired),
        OperationSpecificError::Reason(ReasonCode::SeriesChainBroken),
        OperationSpecificError::Reason(ReasonCode::SeriesPredecessorNotFound),
        OperationSpecificError::Reason(ReasonCode::SeriesSeqNotMonotonic),
        OperationSpecificError::Reason(ReasonCode::UnsupportedAeadProfile),
        OperationSpecificError::Reason(ReasonCode::UnsupportedHpkeSuite),
        OperationSpecificError::Reason(ReasonCode::BackupOmitsInUseSecret),
        OperationSpecificError::Reason(ReasonCode::BackupSupersededByReplacement),
        OperationSpecificError::Reason(ReasonCode::SecretIdReusedForDifferentKey),
        OperationSpecificError::Reason(ReasonCode::RecoveryRequired),
    ],
    // ak.self.keys.backup.unlock_challenge.command.issue.v1
    &[],
    // ak.self.keys.keypackage_claim.read.resolve.v1
    &[OperationSpecificError::Reason(
        ReasonCode::KeypackageUnknown,
    )],
    // ak.self.keys.keypackage_disposal.read.resolve.v1
    &[],
    // ak.self.keys.keypackages.command.claim.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ClaimFailed),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Reason(ReasonCode::KeypackageClaimRateLimited),
        OperationSpecificError::Reason(ReasonCode::LastResortNotSupported),
        OperationSpecificError::Reason(ReasonCode::LastResortRealmAffinityViolation),
        OperationSpecificError::Reason(ReasonCode::LastResortRotationRequired),
        OperationSpecificError::Reason(ReasonCode::PrincipalDeactivated),
        OperationSpecificError::Reason(ReasonCode::UnsupportedCiphersuite),
    ],
    // ak.self.keys.keypackages.command.consume.v1
    &[
        OperationSpecificError::Reason(ReasonCode::DeviceUnauthorized),
        OperationSpecificError::Reason(ReasonCode::KeypackageAlreadyConsumed),
        OperationSpecificError::Reason(ReasonCode::KeypackageUnknown),
    ],
    // ak.self.keys.keypackages.command.revoke.v1
    &[
        OperationSpecificError::Reason(ReasonCode::KeypackageAlreadyConsumed),
        OperationSpecificError::Reason(ReasonCode::KeypackageUnknown),
    ],
    // ak.self.keys.keypackages.command.upload.v1
    &[OperationSpecificError::Reason(
        ReasonCode::UnsupportedCiphersuite,
    )],
    // ak.self.keys.read.lookup.v1
    &[],
    // ak.self.media_service_binding.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Reason(ReasonCode::LimitExceeded),
    ],
    // ak.self.mls.content_recovery.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
    ],
    // ak.self.mls.first_leaf.command.reconcile.v1
    &[
        OperationSpecificError::Reason(ReasonCode::ClaimFailed),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.mls.group_state_material.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::EpochUpdateRequired),
    ],
    // ak.self.mls.recovery_scope.command.reconcile.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
    ],
    // ak.self.mls.removal_target.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.mls.roster_authority.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.read_cursor.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.realm.content.read.search.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::EncryptedScopeServerSearchForbidden),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
    ],
    // ak.self.realm_actor.material.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::IdentityMethodEvidenceInvalid),
        OperationSpecificError::Reason(ReasonCode::DependencyMissing),
        OperationSpecificError::Code(ErrorCode::DuplicateConflict),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.realm_join.command.prepare.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::UnsupportedFeature),
        OperationSpecificError::Reason(ReasonCode::RevisionUnavailable),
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
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.realm_organization.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.realm_state_snapshot.head.read.resolve.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RealmStateSnapshotUnavailable),
        OperationSpecificError::Reason(ReasonCode::RealmStateSnapshotAuthorityUnverified),
    ],
    // ak.self.realm_state_snapshot.resource.get.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RealmStateSnapshotUnavailable),
        OperationSpecificError::Reason(ReasonCode::RealmStateSnapshotAuthorityUnverified),
    ],
    // ak.self.realm_stream.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Code(ErrorCode::NotFound),
    ],
    // ak.self.recovery_policy.resource.get.v1
    &[OperationSpecificError::Reason(
        ReasonCode::RecoveryEvidenceUnbound,
    )],
    // ak.self.recovery_session.command.create.v1
    &[
        OperationSpecificError::Reason(ReasonCode::RecoveryEvidenceUnbound),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyMismatch),
        OperationSpecificError::Reason(ReasonCode::RecoveryPublicationAuthorityInvalid),
    ],
    // ak.self.recovery_session.proof.command.submit.v1
    &[
        OperationSpecificError::Code(ErrorCode::FailedPrecondition),
        OperationSpecificError::Reason(ReasonCode::RecoveryEvidenceUnbound),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyDeviceUnauthorized),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyMismatch),
        OperationSpecificError::Reason(ReasonCode::RecoveryPolicyRevoked),
        OperationSpecificError::Reason(ReasonCode::RecoveryProofKindNotAllowed),
        OperationSpecificError::Reason(ReasonCode::RecoveryProofKindUnimplemented),
        OperationSpecificError::Reason(ReasonCode::RecoverySessionChallengeMismatch),
        OperationSpecificError::Reason(ReasonCode::RecoverySessionNotPending),
        OperationSpecificError::Reason(ReasonCode::Superseded),
    ],
    // ak.self.recovery_session.resource.get.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Reason(ReasonCode::RecoveryEvidenceUnbound),
    ],
    // ak.self.security_transaction.command.create.v1
    &[
        OperationSpecificError::Reason(ReasonCode::DeviceReanchorAuthorityMismatch),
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
        OperationSpecificError::Reason(ReasonCode::StateEntryLimitExceeded),
    ],
    // ak.self.sidecar.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.sidecar.resource.get.v1
    &[OperationSpecificError::Code(ErrorCode::NotFound)],
    // ak.self.signal.command.send.v1
    &[
        OperationSpecificError::Reason(ReasonCode::SignalClassDenied),
        OperationSpecificError::Reason(ReasonCode::SignalTtlOutOfRange),
        OperationSpecificError::Reason(ReasonCode::SignalRailUnavailable),
        OperationSpecificError::Reason(ReasonCode::SignalPlaintextForbidden),
    ],
    // ak.self.signal.stream.subscribe.v1
    &[OperationSpecificError::Reason(
        ReasonCode::SignalRailUnavailable,
    )],
    // ak.self.signer_keys.read.resolve.v1
    &[
        OperationSpecificError::Code(ErrorCode::NotFound),
        OperationSpecificError::Code(ErrorCode::PayloadTooLarge),
        OperationSpecificError::Reason(ReasonCode::LimitExceeded),
    ],
    // ak.self.space.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
    ],
    // ak.self.strand.read.list.v1
    &[
        OperationSpecificError::Reason(ReasonCode::CursorExpired),
        OperationSpecificError::Reason(ReasonCode::CursorIntegrityInvalid),
        OperationSpecificError::Reason(ReasonCode::CursorInvalid),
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

pub(crate) const RECOVERY_RULES: &[crate::recovery::Rule] = &[
    crate::recovery::Rule {
        operation: "ak.edge.push.device_registration.command.register.v1",
        mode: "session_grant",
        status: 409,
        code: "cas_conflict",
        reason: None,
        kind: None,
        entry: None,
        request: &["request_id", "event"],
        response: &["current_revision"],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.edge.push.device_registration.command.unregister.v1",
        mode: "session_grant",
        status: 409,
        code: "cas_conflict",
        reason: None,
        kind: None,
        entry: None,
        request: &["push_registration_handle", "event"],
        response: &["current_revision"],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.peer.mimi.message.command.submit.v1",
        mode: "service_signature",
        status: 409,
        code: "stream_resync_required",
        reason: Some("dependency_missing"),
        kind: None,
        entry: None,
        request: &["event_submission"],
        response: &[],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.self.actor_private_events.command.submit.v1",
        mode: "session_grant",
        status: 409,
        code: "cas_conflict",
        reason: None,
        kind: Some("ak.account_data.set"),
        entry: Some(true),
        request: &["kind", "payload"],
        response: &["account_data_key", "current_revision", "current_entry"],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.self.actor_private_events.command.submit.v1",
        mode: "session_grant",
        status: 409,
        code: "cas_conflict",
        reason: None,
        kind: Some("ak.account_data.set"),
        entry: Some(false),
        request: &["kind", "payload"],
        response: &["account_data_key", "current_revision"],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.self.actor_private_events.command.submit.v1",
        mode: "session_grant",
        status: 409,
        code: "cas_conflict",
        reason: None,
        kind: Some("ak.agent.participation.set"),
        entry: None,
        request: &["kind", "payload"],
        response: &["current_revision", "current_selection"],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.erasure_request.resource.get.v1",
        mode: "erasure_status_token",
        status: 401,
        code: "auth_expired",
        reason: Some("erasure_status_token_expired"),
        kind: None,
        entry: None,
        request: &["request_id"],
        response: &[],
        action: "refresh_auth_and_retry",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.self.actor_private_events.command.submit.v1",
        mode: "session_grant",
        status: 409,
        code: "failed_precondition",
        reason: Some("push_route_inline_registration_required"),
        kind: Some("ak.device.push_route"),
        entry: None,
        request: &["kind", "payload"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.peer.mimi.message.command.submit.v1",
        mode: "http_signature",
        status: 409,
        code: "stream_resync_required",
        reason: Some("dependency_missing"),
        kind: None,
        entry: None,
        request: &["event_submission"],
        response: &[],
        action: "resync_state_and_rebase",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.erasure_request.command.create.v1",
        mode: "session_grant",
        status: 409,
        code: "failed_precondition",
        reason: Some("erasure_request_already_pending"),
        kind: None,
        entry: None,
        request: &["request_id"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.erasure_request.command.create.v1",
        mode: "account_handoff",
        status: 409,
        code: "failed_precondition",
        reason: Some("erasure_request_already_pending"),
        kind: None,
        entry: None,
        request: &["request_id"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.self.agent.action_request.command.settle.v1",
        mode: "session_grant",
        status: 409,
        code: "failed_precondition",
        reason: Some("agent_request_not_expired"),
        kind: None,
        entry: None,
        request: &["agent_id", "request_id"],
        response: &["retry_after_ms"],
        action: "retry_exact_backoff",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.peer.agent.action_request.command.settle.v1",
        mode: "http_signature",
        status: 409,
        code: "failed_precondition",
        reason: Some("agent_request_not_expired"),
        kind: None,
        entry: None,
        request: &["attestation"],
        response: &["retry_after_ms"],
        action: "retry_exact_backoff",
        automatic: true,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.erasure_request.command.recover.v1",
        mode: "none",
        status: 404,
        code: "not_found",
        reason: None,
        kind: None,
        entry: None,
        request: &["request_id"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.erasure_request.resource.get.v1",
        mode: "erasure_status_grant",
        status: 404,
        code: "not_found",
        reason: None,
        kind: None,
        entry: None,
        request: &["request_id"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.device_pairing.command.claim_code.v1",
        mode: "session_grant",
        status: 404,
        code: "not_found",
        reason: None,
        kind: None,
        entry: None,
        request: &["pairing_code"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.device_pairing.command.approve.v1",
        mode: "session_grant",
        status: 409,
        code: "duplicate_conflict",
        reason: None,
        kind: None,
        entry: None,
        request: &["device_pairing_request_id", "authorize_event"],
        response: &[],
        action: "fail_terminal_no_retry",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.recovery_completion_grant.command.issue.v1",
        mode: "account_handoff",
        status: 401,
        code: "unauthenticated",
        reason: Some("proof_invalid"),
        kind: None,
        entry: None,
        request: &["transaction_id", "accepted_device_possession_proof"],
        response: &[],
        action: "reauthenticate_or_recover",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.recovery_completion_grant.command.issue.v1",
        mode: "account_handoff",
        status: 401,
        code: "unauthenticated",
        reason: Some("reauthentication_required"),
        kind: None,
        entry: None,
        request: &["transaction_id", "accepted_device_possession_proof"],
        response: &[],
        action: "reauthenticate_or_recover",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.self.account.read.viewer.v1",
        mode: "session_grant",
        status: 401,
        code: "account_state_blocked",
        reason: Some("account_locked"),
        kind: None,
        entry: None,
        request: &[],
        response: &[],
        action: "reauthenticate_or_recover",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.session_grant.command.issue.v1",
        mode: "account_handoff",
        status: 403,
        code: "account_state_blocked",
        reason: Some("account_locked"),
        kind: None,
        entry: None,
        request: &[],
        response: &[],
        action: "reauthenticate_or_recover",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.self.account.read.viewer.v1",
        mode: "session_grant",
        status: 401,
        code: "account_state_blocked",
        reason: Some("account_deactivated"),
        kind: None,
        entry: None,
        request: &[],
        response: &[],
        action: "reauthenticate_or_recover",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.gate.account.session_grant.command.issue.v1",
        mode: "account_handoff",
        status: 403,
        code: "account_state_blocked",
        reason: Some("account_deactivated"),
        kind: None,
        entry: None,
        request: &[],
        response: &[],
        action: "reauthenticate_or_recover",
        automatic: false,
    },
    crate::recovery::Rule {
        operation: "ak.self.account_data.entry.command.dismiss.v1",
        mode: "session_grant",
        status: 409,
        code: "cas_conflict",
        reason: None,
        kind: None,
        entry: None,
        request: &[
            "account_data_key",
            "dismiss_entry_key",
            "expected_entry_revision",
        ],
        response: &["account_data_key", "current_revision", "current_entry"],
        action: "resync_state_and_rebase",
        automatic: false,
    },
];
