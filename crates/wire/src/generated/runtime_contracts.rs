// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/agent-runtime-scope-registry.json
// Input: registry/contract-registry.json
// Input: deployment-probes.json
// Entries: capability_sets=3, layers=3, feature_additions=1, bootstrap_profiles=2,
// operation_surface_groups=31

use crate::{ServiceOperationId, event_kind_str};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentRuntimeCapability {
    E2ee,
    InteractiveChat,
    RealtimeCall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRuntimeCapabilitySelectionRule {
    AnyActivationOperationPresentInAuthorizingKeyActions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentRuntimeCapabilityDescriptor {
    pub capability: AgentRuntimeCapability,
    pub selection_rule: AgentRuntimeCapabilitySelectionRule,
    pub activation_operations: &'static [ServiceOperationId],
    pub mandatory_operations: &'static [ServiceOperationId],
}

pub const AGENT_RUNTIME_CAPABILITIES: &[AgentRuntimeCapabilityDescriptor] = &[
    AgentRuntimeCapabilityDescriptor {
        capability: AgentRuntimeCapability::E2ee,
        selection_rule: AgentRuntimeCapabilitySelectionRule::AnyActivationOperationPresentInAuthorizingKeyActions,
        activation_operations: &[
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
            ServiceOperationId::SelfKeysKeypackagesCommandConsumeV1,
            ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
            ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1,
        ],
        mandatory_operations: &[
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
            ServiceOperationId::SelfKeysKeypackagesCommandConsumeV1,
            ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
            ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1,
        ],
    },
    AgentRuntimeCapabilityDescriptor {
        capability: AgentRuntimeCapability::InteractiveChat,
        selection_rule: AgentRuntimeCapabilitySelectionRule::AnyActivationOperationPresentInAuthorizingKeyActions,
        activation_operations: &[
            ServiceOperationId::SelfEventsCommandSubmitV1,
            ServiceOperationId::SelfCommittedEventReadScanV1,
            ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
        ],
        mandatory_operations: &[
            ServiceOperationId::SelfEventsCommandSubmitV1,
            ServiceOperationId::SelfCommittedEventReadScanV1,
            ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
        ],
    },
    AgentRuntimeCapabilityDescriptor {
        capability: AgentRuntimeCapability::RealtimeCall,
        selection_rule: AgentRuntimeCapabilitySelectionRule::AnyActivationOperationPresentInAuthorizingKeyActions,
        activation_operations: &[
            ServiceOperationId::SelfCallIceConfigurationReadResolveV1,
            ServiceOperationId::SelfCallInvitationCommandSendV1,
            ServiceOperationId::SelfCallMediaTokenExchangeIssueV1,
        ],
        mandatory_operations: &[
            ServiceOperationId::SelfCallIceConfigurationReadResolveV1,
            ServiceOperationId::SelfCallInvitationCommandSendV1,
            ServiceOperationId::SelfSignalCommandSendV1,
            ServiceOperationId::SelfSignalStreamSubscribeV1,
        ],
    },
];

pub const fn agent_runtime_capability_descriptor(
    capability: AgentRuntimeCapability,
) -> &'static AgentRuntimeCapabilityDescriptor {
    match capability {
        AgentRuntimeCapability::E2ee => &AGENT_RUNTIME_CAPABILITIES[0],
        AgentRuntimeCapability::InteractiveChat => &AGENT_RUNTIME_CAPABILITIES[1],
        AgentRuntimeCapability::RealtimeCall => &AGENT_RUNTIME_CAPABILITIES[2],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentRuntimeScopeLayer {
    Provision,
    KeyAuthorization,
    Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentRuntimeScopeLayerDescriptor {
    pub layer: AgentRuntimeScopeLayer,
    pub missing_reason: &'static str,
    pub recovery: &'static str,
}

pub const AGENT_RUNTIME_SCOPE_LAYERS: &[AgentRuntimeScopeLayerDescriptor] = &[
    AgentRuntimeScopeLayerDescriptor {
        layer: AgentRuntimeScopeLayer::Provision,
        missing_reason: "agent_key_scope_reauthorization_required",
        recovery: "complete_initial_scope_before_provision",
    },
    AgentRuntimeScopeLayerDescriptor {
        layer: AgentRuntimeScopeLayer::KeyAuthorization,
        missing_reason: "agent_key_scope_reauthorization_required",
        recovery: "controller_sign_new_explicit_key_authorization_same_agent",
    },
    AgentRuntimeScopeLayerDescriptor {
        layer: AgentRuntimeScopeLayer::Session,
        missing_reason: "agent_session_scope_refresh_required",
        recovery: "fresh_issue_within_current_key_ceiling_refresh_only_narrows_predecessor",
    },
];

pub const fn agent_runtime_scope_layer_descriptor(
    layer: AgentRuntimeScopeLayer,
) -> &'static AgentRuntimeScopeLayerDescriptor {
    match layer {
        AgentRuntimeScopeLayer::Provision => &AGENT_RUNTIME_SCOPE_LAYERS[0],
        AgentRuntimeScopeLayer::KeyAuthorization => &AGENT_RUNTIME_SCOPE_LAYERS[1],
        AgentRuntimeScopeLayer::Session => &AGENT_RUNTIME_SCOPE_LAYERS[2],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentRuntimeFeature {
    OnlinePresence,
}

pub const AGENT_RUNTIME_FEATURE_OPERATIONS: &[&[ServiceOperationId]] =
    &[&[ServiceOperationId::SelfSignalCommandSendV1]];

pub const fn agent_runtime_feature_operations(
    feature: AgentRuntimeFeature,
) -> &'static [ServiceOperationId] {
    match feature {
        AgentRuntimeFeature::OnlinePresence => AGENT_RUNTIME_FEATURE_OPERATIONS[0],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapProfile {
    OrdinaryCollaboration,
    DirectConversation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapPresence {
    Required,
    Optional,
    Conditional,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapIdSource {
    EventDerived,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapCondition {
    DeclaredPlaintextServiceVisibility,
    InitialDefaultStrandPresent,
    MainStrandInOrdinaryRealm,
    SubjectIsGenesisActorAndMembershipIsJoin,
    SubjectIsPeerParticipantAndMembershipIsJoin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RealmBootstrapExpectedCommitId {
    Null,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmBootstrapSlotDescriptor {
    pub pair_group: Option<&'static str>,
    pub event_kind: &'static str,
    pub presence: RealmBootstrapPresence,
    pub id_source: Option<RealmBootstrapIdSource>,
    pub condition: Option<RealmBootstrapCondition>,
    pub expected_commit_id: Option<RealmBootstrapExpectedCommitId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmBootstrapProfileDescriptor {
    pub profile: RealmBootstrapProfile,
    pub atomic: bool,
    pub all_or_nothing: bool,
    pub genesis_confirms_complete_unit: bool,
    pub ordered_slots: &'static [RealmBootstrapSlotDescriptor],
}

const ORDINARY_COLLABORATION_BOOTSTRAP_SLOTS: &[RealmBootstrapSlotDescriptor] = &[
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_CREATE,
        presence: RealmBootstrapPresence::Required,
        id_source: Some(RealmBootstrapIdSource::EventDerived),
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_PROFILE,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_POLICY_BUNDLE,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_JOIN_RULE,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_HISTORY_ACCESS,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_DISCOVERY,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_ALIAS,
        presence: RealmBootstrapPresence::Optional,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_PLAINTEXT_VISIBLE_SERVICES,
        presence: RealmBootstrapPresence::Conditional,
        id_source: None,
        condition: Some(RealmBootstrapCondition::DeclaredPlaintextServiceVisibility),
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::MEMBER_STATE,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: Some(RealmBootstrapCondition::SubjectIsGenesisActorAndMembershipIsJoin),
        expected_commit_id: Some(RealmBootstrapExpectedCommitId::Null),
    },
    RealmBootstrapSlotDescriptor {
        pair_group: Some("initial_default_strand"),
        event_kind: event_kind_str::STRAND_CREATE,
        presence: RealmBootstrapPresence::Optional,
        id_source: Some(RealmBootstrapIdSource::EventDerived),
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: Some("initial_default_strand"),
        event_kind: event_kind_str::REALM_DEFAULT_STRAND_SET,
        presence: RealmBootstrapPresence::Conditional,
        id_source: None,
        condition: Some(RealmBootstrapCondition::InitialDefaultStrandPresent),
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::MLS_GENESIS,
        presence: RealmBootstrapPresence::Optional,
        id_source: None,
        condition: None,
        expected_commit_id: None,
    },
];

const DIRECT_CONVERSATION_BOOTSTRAP_SLOTS: &[RealmBootstrapSlotDescriptor] = &[
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::REALM_CREATE,
        presence: RealmBootstrapPresence::Required,
        id_source: Some(RealmBootstrapIdSource::EventDerived),
        condition: None,
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::MEMBER_STATE,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: Some(RealmBootstrapCondition::SubjectIsGenesisActorAndMembershipIsJoin),
        expected_commit_id: Some(RealmBootstrapExpectedCommitId::Null),
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::MEMBER_STATE,
        presence: RealmBootstrapPresence::Required,
        id_source: None,
        condition: Some(RealmBootstrapCondition::SubjectIsPeerParticipantAndMembershipIsJoin),
        expected_commit_id: None,
    },
    RealmBootstrapSlotDescriptor {
        pair_group: None,
        event_kind: event_kind_str::STRAND_CREATE,
        presence: RealmBootstrapPresence::Required,
        id_source: Some(RealmBootstrapIdSource::EventDerived),
        condition: Some(RealmBootstrapCondition::MainStrandInOrdinaryRealm),
        expected_commit_id: None,
    },
];

pub const REALM_BOOTSTRAP_PROFILES: &[RealmBootstrapProfileDescriptor] = &[
    RealmBootstrapProfileDescriptor {
        profile: RealmBootstrapProfile::OrdinaryCollaboration,
        atomic: true,
        all_or_nothing: true,
        genesis_confirms_complete_unit: true,
        ordered_slots: ORDINARY_COLLABORATION_BOOTSTRAP_SLOTS,
    },
    RealmBootstrapProfileDescriptor {
        profile: RealmBootstrapProfile::DirectConversation,
        atomic: true,
        all_or_nothing: true,
        genesis_confirms_complete_unit: true,
        ordered_slots: DIRECT_CONVERSATION_BOOTSTRAP_SLOTS,
    },
];

pub const fn realm_bootstrap_profile_descriptor(
    profile: RealmBootstrapProfile,
) -> &'static RealmBootstrapProfileDescriptor {
    match profile {
        RealmBootstrapProfile::OrdinaryCollaboration => &REALM_BOOTSTRAP_PROFILES[0],
        RealmBootstrapProfile::DirectConversation => &REALM_BOOTSTRAP_PROFILES[1],
    }
}

pub fn realm_bootstrap_slot_for_condition(
    profile: RealmBootstrapProfile,
    condition: RealmBootstrapCondition,
) -> Option<&'static RealmBootstrapSlotDescriptor> {
    realm_bootstrap_profile_descriptor(profile)
        .ordered_slots
        .iter()
        .find(|slot| slot.condition == Some(condition))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealmBootstrapFirstContactDescriptor {
    pub require_create_derived_realm_id: bool,
    pub require_complete_genesis_state_commitment: bool,
    pub fail_closed_until_complete: bool,
}

pub const REALM_BOOTSTRAP_FIRST_CONTACT: RealmBootstrapFirstContactDescriptor =
    RealmBootstrapFirstContactDescriptor {
        require_create_derived_realm_id: true,
        require_complete_genesis_state_commitment: true,
        fail_closed_until_complete: true,
    };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationSurfaceGroupDescriptor {
    pub surface: &'static str,
    pub surface_class: &'static str,
    pub profile: Option<&'static str>,
    pub operations: &'static [ServiceOperationId],
}

pub const REGISTERED_OPERATION_SURFACE_GROUPS: &[OperationSurfaceGroupDescriptor] = &[
    OperationSurfaceGroupDescriptor {
        surface: "service_discovery",
        surface_class: "core",
        profile: None,
        operations: &[ServiceOperationId::ServerReadDescribeV1],
    },
    OperationSurfaceGroupDescriptor {
        surface: "identity_registry",
        surface_class: "core",
        profile: None,
        operations: &[
            ServiceOperationId::RootIdentityReadDescribeV1,
            ServiceOperationId::RootIdentityReadResolveV1,
            ServiceOperationId::RootIdentityDocumentReadResolveV1,
            ServiceOperationId::RootIdentityLogReadListV1,
            ServiceOperationId::RootIdentityReceiptReadListV1,
            ServiceOperationId::RootIdentityDidOperationCommandSubmitV1,
            ServiceOperationId::RootIdentityServiceRegistrationCommandEnsureV1,
            ServiceOperationId::RootIdentityServiceRegistrationReadResolveV1,
            ServiceOperationId::RootIdentityOrganizationRegistrationCommandPrepareV1,
            ServiceOperationId::RootIdentityOrganizationRegistrationCommandEnsureV1,
            ServiceOperationId::RootIdentityOrganizationRegistrationResourceGetV1,
            ServiceOperationId::RootIdentityOrganizationRegistrationCommandRevokeV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "security_transactions",
        surface_class: "core",
        profile: None,
        operations: &[
            ServiceOperationId::SelfSecurityTransactionCommandCreateV1,
            ServiceOperationId::SelfSecurityTransactionResourceGetV1,
            ServiceOperationId::SelfSecurityTransactionCommandContinueV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "events_sync",
        surface_class: "core",
        profile: None,
        operations: &[
            ServiceOperationId::SelfEventsCommandSubmitV1,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            ServiceOperationId::SelfCommittedEventDeliveryStatusResourceGetV1,
            ServiceOperationId::SelfCommittedEventReadScanV1,
            ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
            ServiceOperationId::SelfAccountReadViewerV1,
            ServiceOperationId::SelfActorProfileReadResolveV1,
            ServiceOperationId::SelfAccountStreamSubscribeV1,
            ServiceOperationId::SelfRealmStateSnapshotResourceGetV1,
            ServiceOperationId::SelfRealmStateSnapshotHeadReadResolveV1,
            ServiceOperationId::SelfAccountCurrentPrincipalResourceGetV1,
            ServiceOperationId::SelfCurrentStateReadExactV1,
            ServiceOperationId::SelfRealmStreamReadListV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "peer_federation",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::PeerEventsCommandSubmitV1,
            ServiceOperationId::PeerAccountStatusReadResolveV1,
            ServiceOperationId::PeerAccountStatusCommandSubmitV1,
            ServiceOperationId::PeerErasureReceiptCommandSubmitV1,
            ServiceOperationId::PeerErasureReceiptResourceGetV1,
            ServiceOperationId::PeerMlsGroupStateMaterialReadResolveV1,
            ServiceOperationId::PeerMlsRemovalTargetReadResolveV1,
            ServiceOperationId::PeerMlsRosterAuthorityReadResolveV1,
            ServiceOperationId::PeerCommittedEventReadScanV1,
            ServiceOperationId::PeerInvitesCommandSubmitV1,
            ServiceOperationId::PeerContactCommandSubmitV1,
            ServiceOperationId::PeerKeysKeypackagesCommandClaimV1,
            ServiceOperationId::PeerKeysKeypackageClaimReadResolveV1,
            ServiceOperationId::PeerKeysReadLookupV1,
            ServiceOperationId::PeerSignalCommandRelayV1,
            ServiceOperationId::PeerMlsFirstLeafCommandReconcileV1,
            ServiceOperationId::PeerMlsRecoveryScopeCommandReconcileV1,
            ServiceOperationId::PeerMlsClaimFinalityReadResolveV1,
            ServiceOperationId::PeerMlsJoinFinalityReadResolveV1,
            ServiceOperationId::PeerCurrentStateReadExactV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "realm_join_intake",
        surface_class: "core",
        profile: None,
        operations: &[
            ServiceOperationId::PeerRealmJoinReadBootstrapV1,
            ServiceOperationId::PeerRealmJoinReadPreviewV1,
            ServiceOperationId::SelfRealmJoinCommandPrepareV1,
            ServiceOperationId::SelfRealmJoinReadPreviewV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "directory_discovery",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::FindDirectoryReadDescribeV1,
            ServiceOperationId::FindDirectoryRealmReadSearchV1,
            ServiceOperationId::FindDirectoryRealmReadResolveV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "contact_lifecycle",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfContactCommandRequestV1,
            ServiceOperationId::SelfContactCommandRespondV1,
            ServiceOperationId::SelfContactCommandRejectV1,
            ServiceOperationId::SelfContactScopeCommandUpdateV1,
            ServiceOperationId::SelfContactReadListV1,
            ServiceOperationId::SelfContactPrestateReadResolveV1,
            ServiceOperationId::SelfContactCommandTombstoneV1,
            ServiceOperationId::SelfInvitesCommandDispatchV1,
            ServiceOperationId::SelfInviteReceivePolicyResourceGetV1,
            ServiceOperationId::SelfInviteReceivePolicyResourceReplaceV1,
            ServiceOperationId::SelfInviteLocatorCommandIssueV1,
            ServiceOperationId::SelfInviteLocatorCommandRevokeV1,
            ServiceOperationId::SelfInviteLocatorReadListV1,
            ServiceOperationId::SelfDirectConversationReadResolveV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "realm_governance_links",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfRealmLinkReadListV1,
            ServiceOperationId::SelfRealmOrganizationReadListV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "realm_read",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfMlsGroupStateMaterialReadResolveV1,
            ServiceOperationId::SelfMlsRemovalTargetReadResolveV1,
            ServiceOperationId::SelfMlsRosterAuthorityReadResolveV1,
            ServiceOperationId::SelfMlsFirstLeafCommandReconcileV1,
            ServiceOperationId::SelfMlsRecoveryScopeCommandReconcileV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "consent_management",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfConsentReadListV1,
            ServiceOperationId::SelfConsentCommandRequestV1,
            ServiceOperationId::SelfConsentReadCurrentV1,
            ServiceOperationId::PeerConsentReadCurrentV1,
            ServiceOperationId::PeerConsentCommandProxyV1,
            ServiceOperationId::PeerConsentCommandRequestV1,
            ServiceOperationId::PeerConsentEffectCommandPublishV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "account_data",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfAccountDataReadListV1,
            ServiceOperationId::SelfAccountDataResourceGetV1,
            ServiceOperationId::SelfAccountDataEntryCommandDismissV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "read_cursor",
        surface_class: "extension",
        profile: None,
        operations: &[ServiceOperationId::SelfReadCursorReadListV1],
    },
    OperationSurfaceGroupDescriptor {
        surface: "actor_private_events",
        surface_class: "core",
        profile: None,
        operations: &[ServiceOperationId::SelfActorPrivateEventsCommandSubmitV1],
    },
    OperationSurfaceGroupDescriptor {
        surface: "blob_storage",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfBlobCommandUploadV1,
            ServiceOperationId::SelfBlobResourceHeadV1,
            ServiceOperationId::SelfBlobResourceGetV1,
            ServiceOperationId::SelfBlobCommandPresignV1,
            ServiceOperationId::EdgeCaptureBlobCommandUploadV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "realtime_media",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfCallIceConfigurationReadResolveV1,
            ServiceOperationId::SelfSignalCommandSendV1,
            ServiceOperationId::SelfSignalStreamSubscribeV1,
            ServiceOperationId::SelfCallMediaTokenExchangeIssueV1,
            ServiceOperationId::PeerCallMediaTokenExchangeIssueV1,
            ServiceOperationId::SelfMediaServiceBindingReadResolveV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "authz_policy",
        surface_class: "extension",
        profile: None,
        operations: &[ServiceOperationId::SelfAuthzEffectiveGrantReadResolveV1],
    },
    OperationSurfaceGroupDescriptor {
        surface: "device_and_keys",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfDeviceMessagesCommandSendV1,
            ServiceOperationId::SelfDeviceMessagesReadListV1,
            ServiceOperationId::SelfDeviceMessagesCommandAckV1,
            ServiceOperationId::SelfEndpointReconfirmationCommandRegisterV1,
            ServiceOperationId::SelfKeysReadLookupV1,
            ServiceOperationId::SelfSignerKeysReadResolveV1,
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            ServiceOperationId::SelfKeysKeypackagesCommandConsumeV1,
            ServiceOperationId::SelfKeysKeypackagesCommandRevokeV1,
            ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
            ServiceOperationId::SelfKeysBackupResourceReplaceV1,
            ServiceOperationId::SelfKeysBackupReadListV1,
            ServiceOperationId::SelfKeysBackupCommandUnlockV1,
            ServiceOperationId::SelfKeysBackupDeleteChallengeCommandIssueV1,
            ServiceOperationId::SelfKeysBackupUnlockChallengeCommandIssueV1,
            ServiceOperationId::SelfKeysBackupCommandEraseV1,
            ServiceOperationId::SelfMlsContentRecoveryResourceGetV1,
            ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1,
            ServiceOperationId::GateStationEndpointReconfirmationCommandExchangeV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "push",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::EdgePushRegistrationCommandApplyV1,
            ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
            ServiceOperationId::EdgePushDeviceRegistrationCommandUnregisterV1,
            ServiceOperationId::EdgePushCommandNotifyV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "realm_object_read",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfSpaceReadListV1,
            ServiceOperationId::SelfStrandReadListV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "applet",
        surface_class: "interop_bridge",
        profile: None,
        operations: &[
            ServiceOperationId::EdgeAppletReadPingV1,
            ServiceOperationId::EdgeAppletReadDescribeV1,
            ServiceOperationId::EdgeAppletTransactionCommandSubmitV1,
            ServiceOperationId::EdgeAppletActorReadResolveV1,
            ServiceOperationId::EdgeAppletRealmReadResolveV1,
            ServiceOperationId::EdgeAppletProtocolResourceGetV1,
            ServiceOperationId::EdgeAppletGhostReadResolveV1,
            ServiceOperationId::EdgeAppletThirdPartyLocationReadResolveV1,
            ServiceOperationId::EdgeAppletConfigurationCommandExecuteV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "applet_install",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfAppletInstallReadPreviewV1,
            ServiceOperationId::SelfAppletCommandInstallV1,
            ServiceOperationId::SelfAppletRevokeReadPreviewV1,
            ServiceOperationId::SelfAppletCommandRevokeV1,
            ServiceOperationId::EdgeAppletAuthorityMaterialReadResolveV1,
            ServiceOperationId::SelfAppletConfigurationCommandSubmitV1,
            ServiceOperationId::SelfRealmActorMaterialReadResolveV1,
            ServiceOperationId::PeerRealmActorMaterialReadResolveV1,
            ServiceOperationId::PeerAppletConfigurationCommandSubmitV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "mimi_interop",
        surface_class: "interop_bridge",
        profile: None,
        operations: &[
            ServiceOperationId::OpenMimiProviderDirectoryResourceGetV1,
            ServiceOperationId::PeerMimiKeyMaterialExchangeRequestV1,
            ServiceOperationId::PeerMimiMessageCommandSubmitV1,
            ServiceOperationId::PeerMimiStrandCommandUpdateV1,
            ServiceOperationId::PeerMimiConsentCommandRequestV1,
            ServiceOperationId::PeerMimiConsentCommandUpdateV1,
            ServiceOperationId::OpenMimiIdentifierReadLookupV1,
            ServiceOperationId::PeerMimiStrandCommandNotifyV1,
            ServiceOperationId::PeerMimiMediaCommandProxyDownloadV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "device_pairing_handoff",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::OpenDevicePairingReadResolveV1,
            ServiceOperationId::OpenDevicePairingReadStatusV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "invite_locator_handoff",
        surface_class: "extension",
        profile: None,
        operations: &[ServiceOperationId::OpenInviteLocatorReadResolveV1],
    },
    OperationSurfaceGroupDescriptor {
        surface: "identity_resolution",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::OpenPrincipalResolutionResourceGetV1,
            ServiceOperationId::SelfIdentityResolutionAuditReadListV1,
            ServiceOperationId::OpenServiceResolutionResourceGetV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "account_auth",
        surface_class: "deployment_local",
        profile: None,
        operations: &[
            ServiceOperationId::GateAccountAuthenticationHandoffExchangeCreateV1,
            ServiceOperationId::GateAccountReadOnboardingV1,
            ServiceOperationId::GateAccountIdentityCreationCommandAbandonV1,
            ServiceOperationId::GateAccountCommandRegisterV1,
            ServiceOperationId::GateAccountDevicePairingCommandCreateV1,
            ServiceOperationId::GateAccountDevicePairingCommandApproveV1,
            ServiceOperationId::GateAccountDevicePairingCommandClaimCodeV1,
            ServiceOperationId::GateAccountSessionGrantCommandIssueV1,
            ServiceOperationId::GateAccountRecoveryPolicyApprovalCommandIssueV1,
            ServiceOperationId::GateAccountSecurityRotationApprovalCommandIssueV1,
            ServiceOperationId::GateAccountSessionGrantCommandRefreshV1,
            ServiceOperationId::GateAccountRecoveryCompletionGrantCommandIssueV1,
            ServiceOperationId::GateAccountCommandLogoutV1,
            ServiceOperationId::GateAccountErasureRequestCommandCreateV1,
            ServiceOperationId::GateAccountSessionGrantCommandRevokeV1,
            ServiceOperationId::GateAccountErasureRequestCommandRecoverV1,
            ServiceOperationId::GateAccountErasureRequestResourceGetV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "agent_runtime",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfAgentCommandProvisionV1,
            ServiceOperationId::SelfAgentReadListV1,
            ServiceOperationId::SelfAgentResourceGetV1,
            ServiceOperationId::SelfSidecarCommandEnsureV1,
            ServiceOperationId::SelfSidecarResourceGetV1,
            ServiceOperationId::SelfSidecarReadListV1,
            ServiceOperationId::SelfAgentParticipationResourceGetV1,
            ServiceOperationId::SelfAgentActionRequestReadListV1,
            ServiceOperationId::SelfAgentActionRequestCommandSettleV1,
            ServiceOperationId::PeerAgentActionRequestCommandSettleV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "authority_commit",
        surface_class: "core",
        profile: None,
        operations: &[
            ServiceOperationId::OpenRealmAuthorityBundleReadResolveV1,
            ServiceOperationId::PeerRealmAuthorityCommandHandoffV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "call_invitation_admission",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfCallInvitationCommandSendV1,
            ServiceOperationId::PeerCallInvitationCommandRelayV1,
            ServiceOperationId::PeerCallInvitationAdmissionReadResolveV1,
        ],
    },
    OperationSurfaceGroupDescriptor {
        surface: "recovery",
        surface_class: "extension",
        profile: None,
        operations: &[
            ServiceOperationId::SelfRecoveryPolicyResourceGetV1,
            ServiceOperationId::SelfRecoverySessionCommandCreateV1,
            ServiceOperationId::SelfRecoverySessionProofCommandSubmitV1,
            ServiceOperationId::SelfRecoverySessionResourceGetV1,
        ],
    },
];

pub const HIGH_SECURITY_SESSION_OPERATION_PREFIX: &str = "ak.self.";

pub const PQ_HYBRID_TLS_REQUIRED_GROUP: &str = "X25519MLKEM768";
