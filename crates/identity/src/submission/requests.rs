//! Typed traversal of SDK-owned publication requests, never a JSON classifier.

#[cfg(any(feature = "extension-agent", feature = "extension-submission"))]
use arkret_models_collaboration::agent_operations::AgentProvisionRequestBody;
#[cfg(any(feature = "extension-agent", feature = "extension-submission"))]
use arkret_models_collaboration::agent_scope::AgentKeyPairRequestBody;
#[cfg(feature = "extension-submission")]
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerRegisteredAtomicUnit,
};
#[cfg(any(feature = "extension-contact", feature = "extension-submission"))]
use arkret_models_collaboration::contact_operations::{
    ContactAcceptRequestBody, ContactOperationRequestBody, ContactRejectRequestBody,
    ContactScopeUpdateRequestBody, ContactTombstoneRequestBody,
};
#[cfg(feature = "extension-submission")]
use arkret_models_collaboration::message_authoring::MessageSubmitRequestBody;
#[cfg(any(feature = "extension-agent", feature = "extension-submission"))]
use arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry;
#[cfg(any(feature = "extension-applet", feature = "extension-submission"))]
use arkret_models_integration::{
    AppletInstallRequestBody, AppletRevokeRequestBody, AppletTransactionRequestBody,
};
use arkret_models_kernel::account_operations::AccountRegisterRequestBody;
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::device_pairing::AccountDevicePairRequestBody;
use arkret_wire::{
    ActorPrivateEventSubmitRequestBody, AuthoritySubmitRequestBody, Event,
    EventAdmissionSubmission, MlsCommitSubmission, StreamCommit,
};

mod sealed {
    pub trait Sealed {}
}

/// Closed traversal of the originals carried by a concrete SDK request.
/// Downstream crates cannot define another request interpretation.
pub trait PublicationRequest: sealed::Sealed {
    fn producer_events(&self) -> Vec<&Event>;
    fn stream_commits(&self) -> Vec<&StreamCommit> {
        Vec::new()
    }
    fn validate_publication_shape(&self) -> arkret_wire::Result<()>;
}

macro_rules! request {
    ($ty:ty, $this:ident, $events:expr, $validate:expr) => {
        impl sealed::Sealed for $ty {}
        impl PublicationRequest for $ty {
            fn producer_events(&$this) -> Vec<&Event> { $events }
            fn validate_publication_shape(&$this) -> arkret_wire::Result<()> { $validate }
        }
    };
}

#[cfg(any(
    feature = "extension-agent",
    feature = "extension-contact",
    feature = "extension-applet",
    feature = "extension-submission"
))]
fn canonical_shape<T: serde::Serialize>(request: &T) -> arkret_wire::Result<()> {
    arkret_canonical::canonical_json_bytes(request)?;
    Ok(())
}

#[cfg(any(feature = "extension-contact", feature = "extension-submission"))]
request!(
    ContactRejectRequestBody,
    self,
    vec![&self.signed_event],
    if self.signed_event.kind == arkret_wire::EventKind::ContactRejected {
        canonical_shape(self)
    } else {
        Err(arkret_wire::WireError::Protocol(
            "Contact event kind differs from command".into(),
        ))
    }
);
#[cfg(any(feature = "extension-contact", feature = "extension-submission"))]
request!(
    ContactScopeUpdateRequestBody,
    self,
    vec![&self.signed_event],
    if self.signed_event.kind == arkret_wire::EventKind::ContactScopeUpdate {
        canonical_shape(self)
    } else {
        Err(arkret_wire::WireError::Protocol(
            "Contact event kind differs from command".into(),
        ))
    }
);

request!(
    EventAdmissionSubmission,
    self,
    vec![&self.event],
    self.validate()
);

request!(
    MlsCommitSubmission,
    self,
    vec![&self.commit_event],
    self.validate()
);
request!(
    ActorPrivateEventSubmitRequestBody,
    self,
    vec![&self.event],
    self.validate()
);
#[cfg(feature = "extension-submission")]
request!(
    MessageSubmitRequestBody,
    self,
    vec![&self.submission.event],
    self.validate()
);
request!(
    AuthoritySubmitRequestBody,
    self,
    match self {
        Self::Event(value) => vec![&value.event],
        Self::MlsCommit(value) => vec![&value.commit_event],
    },
    self.validate()
);

request!(
    AccountDevicePairRequestBody,
    self,
    vec![&self.authorize_event.event],
    {
        arkret_canonical::canonical_json_bytes(self)?;
        Ok(())
    }
);
#[cfg(any(feature = "extension-agent", feature = "extension-submission"))]
request!(
    AgentKeyPairRequestBody,
    self,
    vec![&self.authorize_event.event],
    canonical_shape(self)
);

#[cfg(any(feature = "extension-agent", feature = "extension-submission"))]
request!(
    AgentProvisionRequestBody,
    self,
    vec![&self.provision_event.event, &self.genesis_event.event],
    {
        self.validate()?;
        canonical_shape(self)
    }
);
#[cfg(any(feature = "extension-agent", feature = "extension-submission"))]
request!(
    SidecarEnsureJournalEntry,
    self,
    vec![&self.create_event, &self.main_strand_event],
    self.validate_shape()
);
#[cfg(any(feature = "extension-contact", feature = "extension-submission"))]
request!(
    ContactOperationRequestBody,
    self,
    vec![&self.signed_event],
    if self.signed_event.kind == arkret_wire::EventKind::ContactRequested {
        canonical_shape(self)
    } else {
        Err(arkret_wire::WireError::Protocol(
            "Contact event kind differs from command".into(),
        ))
    }
);
#[cfg(any(feature = "extension-contact", feature = "extension-submission"))]
request!(
    ContactAcceptRequestBody,
    self,
    vec![&self.signed_event],
    if self.signed_event.kind == arkret_wire::EventKind::ContactAccepted {
        canonical_shape(self)
    } else {
        Err(arkret_wire::WireError::Protocol(
            "Contact event kind differs from command".into(),
        ))
    }
);
#[cfg(any(feature = "extension-contact", feature = "extension-submission"))]
request!(
    ContactTombstoneRequestBody,
    self,
    vec![&self.signed_event],
    if self.signed_event.kind == arkret_wire::EventKind::ContactTombstone {
        canonical_shape(self)
    } else {
        Err(arkret_wire::WireError::Protocol(
            "Contact event kind differs from command".into(),
        ))
    }
);
request!(
    AccountRegisterRequestBody,
    self,
    self.identity_creation
        .as_ref()
        .map(|creation| &creation.pcr_genesis_unit)
        .or_else(|| self
            .published_identity
            .as_ref()
            .map(|published| &published.pcr_genesis_unit))
        .map(|unit| unit.events.iter().collect())
        .unwrap_or_default(),
    self.validate()
);

#[cfg(any(feature = "extension-applet", feature = "extension-submission"))]
request!(
    arkret_models_integration::AppletManagedActorAuthorResponseBody,
    self,
    vec![&self.create_event],
    canonical_shape(self)
);
#[cfg(any(feature = "extension-applet", feature = "extension-submission"))]
request!(
    AppletInstallRequestBody,
    self,
    std::iter::once(&self.authoring_request_basis.registration_event)
        .chain(self.authoring_request_basis.capability_grant_events.iter())
        .collect(),
    {
        self.authoring_request_basis.validate()?;
        canonical_shape(self)
    }
);
#[cfg(any(feature = "extension-applet", feature = "extension-submission"))]
request!(
    AppletRevokeRequestBody,
    self,
    self.capability_revoke_events
        .iter()
        .chain(&self.membership_state_events)
        .map(|slot| &slot.event)
        .collect(),
    canonical_shape(self)
);

#[cfg(any(feature = "extension-applet", feature = "extension-submission"))]
impl sealed::Sealed for AppletTransactionRequestBody {}
#[cfg(any(feature = "extension-applet", feature = "extension-submission"))]
impl PublicationRequest for AppletTransactionRequestBody {
    fn producer_events(&self) -> Vec<&Event> {
        match self {
            Self::Events(body) => body.events.iter().collect(),
            // This branch requests authoring; it does not publish the embedded candidate.
            Self::Authoring(_) => Vec::new(),
        }
    }
    fn stream_commits(&self) -> Vec<&StreamCommit> {
        Vec::new()
    }
    fn validate_publication_shape(&self) -> arkret_wire::Result<()> {
        self.validate()
    }
}
request!(
    SelfAuthoritySubmitRequestBody,
    self,
    match self {
        Self::Event(value) => vec![&value.event],
        Self::MlsCommit(value) => vec![&value.commit_event],
        Self::OrdinaryRealmBootstrap(value) =>
            value.events.iter().map(|slot| &slot.event).collect(),
        Self::DirectConversationFounding(value) =>
            value.events.iter().map(|slot| &slot.event).collect(),
        Self::MembershipCompensation(value) => vec![&value.event_submission.event],
    },
    self.validate()
);

#[cfg(feature = "extension-submission")]
impl sealed::Sealed for PeerAuthoritySubmitRequestBody {}

#[cfg(feature = "extension-submission")]
impl PublicationRequest for PeerAuthoritySubmitRequestBody {
    fn producer_events(&self) -> Vec<&Event> {
        match self {
            Self::AuthorityForwardEvent(value) => vec![&value.event_submission.event],
            Self::AuthorityForwardMls(value) => vec![&value.mls_submission.commit_event],
            Self::AuthorityForwardDirectConversation(value) => value
                .direct_conversation_founding_forward
                .unit
                .events
                .iter()
                .map(|row| &row.event)
                .collect(),
            Self::AuthorityForwardCompensation(value) => {
                vec![&value.atomic_submission.event_submission.event]
            }

            Self::CommittedReplication(value) => value
                .replications
                .iter()
                .map(|slot| &slot.event_submission.event)
                .collect(),
            Self::RegisteredAtomicUnit(value) => match &value.unit {
                PeerRegisteredAtomicUnit::DirectConversationFounding(value) => value
                    .committed_events
                    .iter()
                    .map(|slot| &slot.event_submission.event)
                    .collect(),
                PeerRegisteredAtomicUnit::MembershipCompensation(value) => {
                    vec![&value.committed_event.event_submission.event]
                }
            },
        }
    }

    fn stream_commits(&self) -> Vec<&StreamCommit> {
        match self {
            Self::AuthorityForwardEvent(_) => Vec::new(),
            Self::AuthorityForwardMls(_) => Vec::new(),
            Self::AuthorityForwardCompensation(_) | Self::AuthorityForwardDirectConversation(_) => {
                Vec::new()
            }

            Self::CommittedReplication(value) => value
                .replications
                .iter()
                .map(|slot| &slot.source_commit)
                .collect(),
            Self::RegisteredAtomicUnit(value) => match &value.unit {
                PeerRegisteredAtomicUnit::DirectConversationFounding(value) => value
                    .committed_events
                    .iter()
                    .map(|slot| &slot.source_commit)
                    .collect(),
                PeerRegisteredAtomicUnit::MembershipCompensation(value) => {
                    vec![&value.committed_event.source_commit]
                }
            },
        }
    }

    fn validate_publication_shape(&self) -> arkret_wire::Result<()> {
        match self {
            Self::AuthorityForwardMls(value) if value.is_original_result_probe() => {
                value.validate_replay_shape()
            }
            _ => self.validate(),
        }
    }
}

// A durable security transaction publishes these exact producer batches later.
request!(
    arkret_models_crypto::SecurityTransactionCreateRequestBody,
    self,
    match self {
        Self::Recovery(value) => value
            .recovery_receipt
            .recovery_unit
            .events
            .iter()
            .map(|slot| &slot.event)
            .collect(),
        Self::SecurityRotation(value) => std::iter::once(&value.prepared_plan.revoke_unit.request)
            .chain(
                value
                    .prepared_plan
                    .backup_rotations
                    .iter()
                    .map(|rotation| &rotation.active_series_unit.request),
            )
            .map(|slot| &slot.event)
            .collect(),
    },
    self.validate()
);
