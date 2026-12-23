// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Entries: operation_bundles=37 features=10

use crate::{BindingKind, ServiceKind, ServiceOperationId};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationBindingPair {
    pub operation_id: ServiceOperationId,
    pub binding_kind: BindingKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationBundleDescriptor {
    pub operation_bundle_id: &'static str,
    pub service_kind: ServiceKind,
    pub members: &'static [OperationBindingPair],
}
impl OperationBundleDescriptor {
    pub fn contains(&self, operation_id: ServiceOperationId, binding_kind: BindingKind) -> bool {
        self.members
            .iter()
            .any(|pair| pair.operation_id == operation_id && pair.binding_kind == binding_kind)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureStatus {
    Active,
    Experimental,
    TestOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureDescriptor {
    pub feature_id: &'static str,
    pub status: FeatureStatus,
    pub defined_in: &'static str,
    pub service_kinds: &'static [ServiceKind],
    pub required_operation_pairs: &'static [OperationBindingPair],
    pub required_profiles: &'static [&'static str],
    pub required_limits: &'static [&'static str],
    pub semantic_guarantees: &'static [&'static str],
    pub conflicts: &'static [&'static str],
}

pub const DISCOVERY_BOOTSTRAP_BINDING: OperationBindingPair = OperationBindingPair {
    operation_id: ServiceOperationId::ServerReadDescribeV1,
    binding_kind: BindingKind::HttpJson,
};

pub const OPERATION_BUNDLES: &[OperationBundleDescriptor] = &[
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.applet_service.applet_current.v1",
        service_kind: ServiceKind::AppletService,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletActorReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletConfigurationCommandExecuteV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletProtocolResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletReadDescribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletReadPingV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletRealmReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletThirdPartyLocationReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletTransactionCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.applet_service.service_resolution.v1",
        service_kind: ServiceKind::AppletService,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::OpenServiceResolutionResourceGetV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.blob_node.blob_presign.v1",
        service_kind: ServiceKind::BlobNode,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfBlobCommandPresignV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.blob_node.blob_storage.v1",
        service_kind: ServiceKind::BlobNode,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfBlobCommandUploadV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfBlobResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfBlobResourceHeadV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.directory_service.public_read.v1",
        service_kind: ServiceKind::DirectoryService,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::FindDirectoryReadDescribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::FindDirectoryRealmReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::FindDirectoryRealmReadSearchV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.identity_registry.http_core.v1",
        service_kind: ServiceKind::IdentityRegistry,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityDidOperationCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityDocumentReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityLogReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id:
                    ServiceOperationId::RootIdentityOrganizationRegistrationCommandEnsureV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id:
                    ServiceOperationId::RootIdentityOrganizationRegistrationCommandPrepareV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id:
                    ServiceOperationId::RootIdentityOrganizationRegistrationCommandRevokeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityOrganizationRegistrationResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityReadDescribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityReceiptReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityServiceRegistrationCommandEnsureV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityServiceRegistrationReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.media_service.token_issuer.v1",
        service_kind: ServiceKind::MediaService,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::PeerCallMediaTokenExchangeIssueV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.push_gateway.http_notify.v1",
        service_kind: ServiceKind::PushGateway,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::EdgePushCommandNotifyV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.push_gateway.registration_handoff.v1",
        service_kind: ServiceKind::PushGateway,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgePushRegistrationCommandApplyV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenServiceResolutionResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.account_authority_support_current.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountAuthenticationHandoffExchangeCreateV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountCommandRegisterV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountRecoveryCompletionGrantCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountRecoveryPolicyApprovalCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountSecurityRotationApprovalCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountSessionGrantCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountSessionGrantCommandRefreshV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityDocumentReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityReadDescribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::RootIdentityReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.account_gate_erasure.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountErasureRequestCommandCreateV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountErasureRequestCommandRecoverV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountErasureRequestResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.account_gate_onboarding.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountIdentityCreationCommandAbandonV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountReadOnboardingV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.account_gate_pairing.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountDevicePairingCommandClaimCodeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountDevicePairingCommandCreateV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.account_gate_pairing_approval.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::GateAccountDevicePairingCommandApproveV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.account_gate_session_revocation.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountCommandLogoutV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::GateAccountSessionGrantCommandRevokeV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.agent_action_governance.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::PeerAgentActionRequestCommandSettleV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.agent_action_home.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAgentActionRequestCommandSettleV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAgentActionRequestReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.agent_runtime.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAgentCommandProvisionV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAgentParticipationResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAgentReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAgentResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSidecarCommandEnsureV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSidecarReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSidecarResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.applet.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletGhostReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletReadDescribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletReadPingV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletTransactionCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.applet_install.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgeAppletAuthorityMaterialReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerAppletConfigurationCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerRealmActorMaterialReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAppletCommandInstallV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAppletCommandRevokeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAppletConfigurationCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAppletInstallReadPreviewV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAppletRevokeReadPreviewV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmActorMaterialReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.blob_presign.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfBlobCommandPresignV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.blob_storage.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfBlobCommandUploadV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfBlobResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfBlobResourceHeadV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.call_ice.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfCallIceConfigurationReadResolveV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.capture_blob.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::EdgeCaptureBlobCommandUploadV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.core_base.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id:
                    ServiceOperationId::GateStationEndpointReconfirmationCommandExchangeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenInviteLocatorReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenPrincipalResolutionResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenRealmAuthorityBundleReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenServiceResolutionResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerAccountStatusCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerAccountStatusReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerCommittedEventReadScanV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerConsentCommandProxyV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerConsentCommandRequestV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerConsentEffectCommandPublishV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerConsentReadCurrentV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerContactCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerCurrentStateReadExactV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerErasureReceiptCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerErasureReceiptResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerEventsCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerInvitesCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerKeysKeypackageClaimReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerKeysKeypackagesCommandClaimV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerKeysReadLookupV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsClaimFinalityReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsFirstLeafCommandReconcileV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsGroupStateMaterialReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsJoinFinalityReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsRecoveryScopeCommandReconcileV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsRemovalTargetReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMlsRosterAuthorityReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerRealmJoinReadBootstrapV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerRealmJoinReadPreviewV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerSignalCommandRelayV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountCurrentPrincipalResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountReadViewerV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountStreamSubscribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountDataEntryCommandDismissV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountDataReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountDataResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfActorPrivateEventsCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfActorProfileReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAuthzEffectiveGrantReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCommittedEventDeliveryStatusResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCommittedEventReadScanV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCommittedEventResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfConsentCommandRequestV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfConsentReadCurrentV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfConsentReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactCommandRejectV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactCommandRequestV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactCommandRespondV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactCommandTombstoneV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactPrestateReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfContactScopeCommandUpdateV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCurrentStateReadExactV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfDeviceMessagesCommandAckV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfDeviceMessagesCommandSendV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfDeviceMessagesReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfDirectConversationReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfEndpointReconfirmationCommandRegisterV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfEventsCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfIdentityResolutionAuditReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfInviteLocatorCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfInviteLocatorCommandRevokeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfInviteLocatorReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfInviteReceivePolicyResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfInviteReceivePolicyResourceReplaceV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysBackupCommandEraseV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysBackupCommandUnlockV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysBackupDeleteChallengeCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysBackupReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysBackupResourceReplaceV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysBackupUnlockChallengeCommandIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysKeypackagesCommandConsumeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysKeypackagesCommandRevokeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysReadLookupV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMlsContentRecoveryResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMlsFirstLeafCommandReconcileV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMlsGroupStateMaterialReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMlsRecoveryScopeCommandReconcileV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMlsRemovalTargetReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMlsRosterAuthorityReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfReadCursorReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmJoinCommandPrepareV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmJoinReadPreviewV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmLinkReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmOrganizationReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmStateSnapshotHeadReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmStreamReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSecurityTransactionCommandContinueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSecurityTransactionCommandCreateV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSecurityTransactionResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSignalCommandSendV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSignalStreamSubscribeV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSignerKeysReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSpaceReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfStrandReadListV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.device_pairing_handoff_read.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenDevicePairingReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenDevicePairingReadStatusV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.invite_delivery.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfInvitesCommandDispatchV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.keypackage_claim_read.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfKeysKeypackageDisposalReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.media_issuer.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::PeerCallMediaTokenExchangeIssueV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.media_relay.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerCallInvitationCommandRelayV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerCallInvitationAdmissionReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCallInvitationCommandSendV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCallMediaTokenExchangeIssueV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfMediaServiceBindingReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.mimi_interop.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenMimiIdentifierReadLookupV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::OpenMimiProviderDirectoryResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiConsentCommandRequestV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiConsentCommandUpdateV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiKeyMaterialExchangeRequestV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiMediaCommandProxyDownloadV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiMessageCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiStrandCommandNotifyV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::PeerMimiStrandCommandUpdateV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.push.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgePushDeviceRegistrationCommandRegisterV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::EdgePushDeviceRegistrationCommandUnregisterV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.realm_authority_handoff.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::PeerRealmAuthorityCommandHandoffV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.recovery.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRecoveryPolicyResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRecoverySessionCommandCreateV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRecoverySessionProofCommandSubmitV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRecoverySessionResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.snapshot_exact_read.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfRealmStateSnapshotResourceGetV1,
            binding_kind: BindingKind::HttpJson,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.tus_upload.v1",
        service_kind: ServiceKind::Station,
        members: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfBlobCommandUploadV1,
            binding_kind: BindingKind::Tus,
        }],
    },
    OperationBundleDescriptor {
        operation_bundle_id: "ak.operation_bundle.station.websocket.v1",
        service_kind: ServiceKind::Station,
        members: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfAccountStreamSubscribeV1,
                binding_kind: BindingKind::Websocket,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfCommittedEventStreamSubscribeV1,
                binding_kind: BindingKind::Websocket,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfSignalStreamSubscribeV1,
                binding_kind: BindingKind::Websocket,
            },
        ],
    },
];

pub fn operation_bundle_descriptor(
    operation_bundle_id: &str,
) -> Option<&'static OperationBundleDescriptor> {
    OPERATION_BUNDLES
        .binary_search_by_key(&operation_bundle_id, |row| row.operation_bundle_id)
        .ok()
        .map(|index| &OPERATION_BUNDLES[index])
}
pub fn operation_bundles_for_service_kind(
    service_kind: ServiceKind,
) -> impl Iterator<Item = &'static OperationBundleDescriptor> {
    OPERATION_BUNDLES
        .iter()
        .filter(move |bundle| bundle.service_kind == service_kind)
}
pub fn operation_binding_is_registered(
    operation_id: ServiceOperationId,
    binding_kind: BindingKind,
) -> bool {
    DISCOVERY_BOOTSTRAP_BINDING
        == OperationBindingPair {
            operation_id,
            binding_kind,
        }
        || OPERATION_BUNDLES
            .iter()
            .any(|bundle| bundle.contains(operation_id, binding_kind))
}

pub const FEATURES: &[FeatureDescriptor] = &[
    FeatureDescriptor {
        feature_id: "ak.feature.blob.resumable_upload.tus.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/crypto-media/media-and-blob.md#21-可续传上传resumable-upload-bindingoptional-extension",
        service_kinds: &[],
        required_operation_pairs: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfBlobCommandUploadV1,
            binding_kind: BindingKind::Tus,
        }],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.detached_jws.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/conformance/encoding.md",
        service_kinds: &[],
        required_operation_pairs: &[],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[concat!(
            "Detached JWS inputs and verification results follow the canonical Arkret ",
            "detached-signature transcript.",
        )],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.direct_conversation_realm_role.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/identity/contact-and-direct-conversation.md",
        service_kinds: &[],
        required_operation_pairs: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfDirectConversationReadResolveV1,
            binding_kind: BindingKind::HttpJson,
        }],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.identity.webvh_native_log.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/identity/identity-did.md",
        service_kinds: &[],
        required_operation_pairs: &[],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[
            "Identity resolution verifies and serves the native did:webvh log contract.",
        ],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.invite_addressing.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/sync/invite-addressing.md",
        service_kinds: &[],
        required_operation_pairs: &[],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[concat!(
            "Invite addressing accepts only the registered introduction kinds and advertised ",
            "maximum-behavior policy.",
        )],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.message_content_block.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/models/strand-and-message.md",
        service_kinds: &[],
        required_operation_pairs: &[],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[
            "Message bodies accept the versioned Content Block structural contract.",
        ],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.mls_last_resort_keypackage.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/crypto-media/encryption-and-audit.md",
        service_kinds: &[],
        required_operation_pairs: &[],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[concat!(
            "Last-resort KeyPackages follow the replay, consumption, and rotation rules of the ",
            "normative MLS contract. Expiry bounds new distribution eligibility only; captured Welcome ",
            "confidentiality is not restored by expiry or rotation, and future epoch recovery depends ",
            "on effective secret updates and the MLS threat conditions.",
        )],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.notifications.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/sync/client-sync.md",
        service_kinds: &[],
        required_operation_pairs: &[],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[concat!(
            "The deployment can emit the normative notification projection without implying push ",
            "transport support.",
        )],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.realm_state_snapshot.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/sync/service-surface.md",
        service_kinds: &[],
        required_operation_pairs: &[
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmStateSnapshotResourceGetV1,
                binding_kind: BindingKind::HttpJson,
            },
            OperationBindingPair {
                operation_id: ServiceOperationId::SelfRealmStateSnapshotHeadReadResolveV1,
                binding_kind: BindingKind::HttpJson,
            },
        ],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[],
        conflicts: &[],
    },
    FeatureDescriptor {
        feature_id: "ak.feature.sync_stream.v1",
        status: FeatureStatus::Active,
        defined_in: "zh/sync/client-sync.md",
        service_kinds: &[],
        required_operation_pairs: &[OperationBindingPair {
            operation_id: ServiceOperationId::SelfAccountStreamSubscribeV1,
            binding_kind: BindingKind::HttpJson,
        }],
        required_profiles: &[],
        required_limits: &[],
        semantic_guarantees: &[],
        conflicts: &[],
    },
];

pub fn feature_descriptor(feature_id: &str) -> Option<&'static FeatureDescriptor> {
    FEATURES
        .binary_search_by_key(&feature_id, |row| row.feature_id)
        .ok()
        .map(|index| &FEATURES[index])
}

impl FeatureDescriptor {
    pub const BLOB_RESUMABLE_UPLOAD_TUS_V1: &'static str =
        "ak.feature.blob.resumable_upload.tus.v1";
    pub const DETACHED_JWS_V1: &'static str = "ak.feature.detached_jws.v1";
    pub const DIRECT_CONVERSATION_REALM_ROLE_V1: &'static str =
        "ak.feature.direct_conversation_realm_role.v1";
    pub const IDENTITY_WEBVH_NATIVE_LOG_V1: &'static str =
        "ak.feature.identity.webvh_native_log.v1";
    pub const INVITE_ADDRESSING_V1: &'static str = "ak.feature.invite_addressing.v1";
    pub const MESSAGE_CONTENT_BLOCK_V1: &'static str = "ak.feature.message_content_block.v1";
    pub const MLS_LAST_RESORT_KEYPACKAGE_V1: &'static str =
        "ak.feature.mls_last_resort_keypackage.v1";
    pub const NOTIFICATIONS_V1: &'static str = "ak.feature.notifications.v1";
    pub const REALM_STATE_SNAPSHOT_V1: &'static str = "ak.feature.realm_state_snapshot.v1";
    pub const SYNC_STREAM_V1: &'static str = "ak.feature.sync_stream.v1";
}

impl OperationBundleDescriptor {
    pub const APPLET_SERVICE_APPLET_CURRENT_V1: &'static str =
        "ak.operation_bundle.applet_service.applet_current.v1";
    pub const APPLET_SERVICE_SERVICE_RESOLUTION_V1: &'static str =
        "ak.operation_bundle.applet_service.service_resolution.v1";
    pub const BLOB_NODE_BLOB_PRESIGN_V1: &'static str =
        "ak.operation_bundle.blob_node.blob_presign.v1";
    pub const BLOB_NODE_BLOB_STORAGE_V1: &'static str =
        "ak.operation_bundle.blob_node.blob_storage.v1";
    pub const DIRECTORY_SERVICE_PUBLIC_READ_V1: &'static str =
        "ak.operation_bundle.directory_service.public_read.v1";
    pub const IDENTITY_REGISTRY_HTTP_CORE_V1: &'static str =
        "ak.operation_bundle.identity_registry.http_core.v1";
    pub const MEDIA_SERVICE_TOKEN_ISSUER_V1: &'static str =
        "ak.operation_bundle.media_service.token_issuer.v1";
    pub const PUSH_GATEWAY_HTTP_NOTIFY_V1: &'static str =
        "ak.operation_bundle.push_gateway.http_notify.v1";
    pub const PUSH_GATEWAY_REGISTRATION_HANDOFF_V1: &'static str =
        "ak.operation_bundle.push_gateway.registration_handoff.v1";
    pub const STATION_ACCOUNT_AUTHORITY_SUPPORT_CURRENT_V1: &'static str =
        "ak.operation_bundle.station.account_authority_support_current.v1";
    pub const STATION_ACCOUNT_GATE_ERASURE_V1: &'static str =
        "ak.operation_bundle.station.account_gate_erasure.v1";
    pub const STATION_ACCOUNT_GATE_ONBOARDING_V1: &'static str =
        "ak.operation_bundle.station.account_gate_onboarding.v1";
    pub const STATION_ACCOUNT_GATE_PAIRING_V1: &'static str =
        "ak.operation_bundle.station.account_gate_pairing.v1";
    pub const STATION_ACCOUNT_GATE_PAIRING_APPROVAL_V1: &'static str =
        "ak.operation_bundle.station.account_gate_pairing_approval.v1";
    pub const STATION_ACCOUNT_GATE_SESSION_REVOCATION_V1: &'static str =
        "ak.operation_bundle.station.account_gate_session_revocation.v1";
    pub const STATION_AGENT_ACTION_GOVERNANCE_V1: &'static str =
        "ak.operation_bundle.station.agent_action_governance.v1";
    pub const STATION_AGENT_ACTION_HOME_V1: &'static str =
        "ak.operation_bundle.station.agent_action_home.v1";
    pub const STATION_AGENT_RUNTIME_V1: &'static str =
        "ak.operation_bundle.station.agent_runtime.v1";
    pub const STATION_APPLET_V1: &'static str = "ak.operation_bundle.station.applet.v1";
    pub const STATION_APPLET_INSTALL_V1: &'static str =
        "ak.operation_bundle.station.applet_install.v1";
    pub const STATION_BLOB_PRESIGN_V1: &'static str = "ak.operation_bundle.station.blob_presign.v1";
    pub const STATION_BLOB_STORAGE_V1: &'static str = "ak.operation_bundle.station.blob_storage.v1";
    pub const STATION_CALL_ICE_V1: &'static str = "ak.operation_bundle.station.call_ice.v1";
    pub const STATION_CAPTURE_BLOB_V1: &'static str = "ak.operation_bundle.station.capture_blob.v1";
    pub const STATION_CORE_BASE_V1: &'static str = "ak.operation_bundle.station.core_base.v1";
    pub const STATION_DEVICE_PAIRING_HANDOFF_READ_V1: &'static str =
        "ak.operation_bundle.station.device_pairing_handoff_read.v1";
    pub const STATION_INVITE_DELIVERY_V1: &'static str =
        "ak.operation_bundle.station.invite_delivery.v1";
    pub const STATION_KEYPACKAGE_CLAIM_READ_V1: &'static str =
        "ak.operation_bundle.station.keypackage_claim_read.v1";
    pub const STATION_MEDIA_ISSUER_V1: &'static str = "ak.operation_bundle.station.media_issuer.v1";
    pub const STATION_MEDIA_RELAY_V1: &'static str = "ak.operation_bundle.station.media_relay.v1";
    pub const STATION_MIMI_INTEROP_V1: &'static str = "ak.operation_bundle.station.mimi_interop.v1";
    pub const STATION_PUSH_V1: &'static str = "ak.operation_bundle.station.push.v1";
    pub const STATION_REALM_AUTHORITY_HANDOFF_V1: &'static str =
        "ak.operation_bundle.station.realm_authority_handoff.v1";
    pub const STATION_RECOVERY_V1: &'static str = "ak.operation_bundle.station.recovery.v1";
    pub const STATION_SNAPSHOT_EXACT_READ_V1: &'static str =
        "ak.operation_bundle.station.snapshot_exact_read.v1";
    pub const STATION_TUS_UPLOAD_V1: &'static str = "ak.operation_bundle.station.tus_upload.v1";
    pub const STATION_WEBSOCKET_V1: &'static str = "ak.operation_bundle.station.websocket.v1";
}
