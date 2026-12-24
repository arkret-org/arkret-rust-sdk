//! Client-local creator intent constrained by the normative bootstrap registry.
//! This record is never a wire request or a shared current-state value.

use arkret_models_crypto::MlsGovernanceBindingPayload;
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_wire::{
    ActorId, DeviceId, DidUrl, EventId, EventKind, MlsCreatorBootstrapState, MlsGroupId, ScopeRef,
    StreamCommit,
};
use serde::{Deserialize, Serialize};

use crate::internal_prelude::{Result, WireError};

mod genesis;
pub use genesis::*;

arkret_canonical::string_marker!(MlsCreatorBootstrapOperation, MlsGenesis, "mls_genesis");

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapIntent {
    owner_actor_id: ActorId,
    effective_scope: ScopeRef,
    operation: MlsCreatorBootstrapOperation,
    creator_device_id: DeviceId,
    creator_signer_method: DidUrl,
    creator_endpoint: arkret_wire::EndpointId,
    mls_group_id: MlsGroupId,
}

impl MlsCreatorBootstrapIntent {
    pub fn new(
        owner_actor_id: ActorId,
        effective_scope: ScopeRef,
        creator_device_id: DeviceId,
        creator_signer_method: DidUrl,
    ) -> Result<Self> {
        let value = Self {
            owner_actor_id,
            operation: MlsCreatorBootstrapOperation::MlsGenesis,
            creator_endpoint: arkret_wire::EndpointId::Device {
                device_id: creator_device_id.clone(),
            },
            mls_group_id: effective_scope.canonical_mls_group_id()?,
            effective_scope,
            creator_device_id,
            creator_signer_method,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<()> {
        if !matches!(self.effective_scope, ScopeRef::Realm { .. })
            || self.owner_actor_id.as_account_id().is_none()
            || self.mls_group_id != self.effective_scope.canonical_mls_group_id()?
            || self.creator_endpoint
                != (arkret_wire::EndpointId::Device {
                    device_id: self.creator_device_id.clone(),
                })
        {
            return Err(WireError::Protocol("invalid creator coordinates".into()));
        }
        Ok(())
    }

    pub fn binding(&self) -> Result<MlsGovernanceBindingPayload> {
        MlsGovernanceBindingPayload::new(self.effective_scope.clone(), None, 0, 0, 0)
    }
    pub fn owner_actor_id(&self) -> &ActorId {
        &self.owner_actor_id
    }
    pub fn effective_scope(&self) -> &ScopeRef {
        &self.effective_scope
    }
    pub fn creator_device_id(&self) -> &DeviceId {
        &self.creator_device_id
    }
    pub fn creator_signer_method(&self) -> &DidUrl {
        &self.creator_signer_method
    }
    pub fn creator_endpoint(&self) -> &arkret_wire::EndpointId {
        &self.creator_endpoint
    }
    pub fn mls_group_id(&self) -> &MlsGroupId {
        &self.mls_group_id
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapReadyReceipt {
    effective_scope: ScopeRef,
    accepted_genesis_event_id: EventId,
    commits: Vec<StreamCommit>,
}

impl MlsCreatorBootstrapReadyReceipt {
    pub fn accepted_genesis_event_id(&self) -> &EventId {
        &self.accepted_genesis_event_id
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapRecord {
    intent: MlsCreatorBootstrapIntent,
    attempt_generation: u64,
    genesis_event_id: EventId,
    outbound_queue_item_id: EventId,
    disposition: Disposition,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Disposition {
    GenesisStaged {
        device: Box<MlsCreatorBootstrapDeviceAuthority>,
        epoch_zero: Box<MlsCreatorBootstrapEpochZero>,
        request: Box<SelfAuthoritySubmitRequestBody>,
    },
    Ready {
        receipt: MlsCreatorBootstrapReadyReceipt,
    },
    Rejected {
        error_code: String,
    },
    Superseded {
        winning_genesis_event_id: EventId,
    },
    Quarantined {
        diagnostic: String,
        recovery: Vec<u8>,
    },
}

impl MlsCreatorBootstrapRecord {
    pub fn stage(
        intent: MlsCreatorBootstrapIntent,
        device: MlsCreatorBootstrapDeviceAuthority,
        epoch_zero: MlsCreatorBootstrapEpochZero,
        request: SelfAuthoritySubmitRequestBody,
        prior: Option<&Self>,
    ) -> Result<Self> {
        let (outbound_queue_item_id, genesis) = Self::slots(&request)?;
        let attempt_generation = match prior {
            None => 0,
            Some(previous) if previous.rejection().is_some() && previous.intent == intent => {
                previous
                    .attempt_generation
                    .checked_add(1)
                    .ok_or_else(|| WireError::Protocol("creator generation exhausted".into()))?
            }
            _ => {
                return Err(WireError::Protocol(
                    "creator attempt cannot be replaced".into(),
                ));
            }
        };
        let value = Self {
            intent,
            attempt_generation,
            genesis_event_id: genesis.event.event_id.clone(),
            outbound_queue_item_id,
            disposition: Disposition::GenesisStaged {
                device: Box::new(device),
                epoch_zero: Box::new(epoch_zero),
                request: Box::new(request),
            },
        };
        value.validate()?;
        Ok(value)
    }

    fn slots(
        request: &SelfAuthoritySubmitRequestBody,
    ) -> Result<(EventId, &arkret_wire::EventAdmissionSubmission)> {
        request.validate()?;
        match request {
            SelfAuthoritySubmitRequestBody::Event(slot) => Ok((slot.event.event_id.clone(), slot)),
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => Ok((
                unit.events[0].event.event_id.clone(),
                unit.events
                    .last()
                    .ok_or_else(|| WireError::Protocol("empty founding".into()))?,
            )),
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
                Ok((unit.events[0].event.event_id.clone(), &unit.events[4]))
            }
            _ => Err(WireError::Protocol("invalid creator submission".into())),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.intent.validate()?;
        match &self.disposition {
            Disposition::GenesisStaged {
                device,
                epoch_zero,
                request,
            } => {
                let (queue_id, slot) = Self::slots(request)?;
                epoch_zero.validate_binding(&self.intent, device)?;
                let frozen = epoch_zero.signed_genesis();
                let material = arkret_wire::MlsGroupStateMaterial::from_bytes(
                    epoch_zero.group_info_bytes(),
                    epoch_zero.ratchet_tree_bytes(),
                );
                if queue_id != self.outbound_queue_item_id
                    || slot.event != *frozen.event()
                    || slot.event.event_id != self.genesis_event_id
                    || slot.mls_group_state_material.as_ref() != Some(&material)
                {
                    return Err(WireError::Protocol(
                        "creator queue differs from signed Genesis".into(),
                    ));
                }
            }
            Disposition::Ready { receipt }
                if receipt.accepted_genesis_event_id == self.genesis_event_id
                    && receipt.effective_scope == self.intent.effective_scope
                    && receipt
                        .commits
                        .last()
                        .is_some_and(|c| c.event_ref == self.genesis_event_id) => {}
            Disposition::Rejected { error_code } if !error_code.is_empty() => {}
            Disposition::Superseded {
                winning_genesis_event_id,
            } if winning_genesis_event_id != &self.genesis_event_id => {}
            Disposition::Quarantined {
                diagnostic,
                recovery,
            } if !diagnostic.is_empty() && !recovery.is_empty() => {}
            _ => {
                return Err(WireError::Protocol(
                    "invalid creator terminal receipt".into(),
                ));
            }
        }
        Ok(())
    }
    pub fn state(&self) -> MlsCreatorBootstrapState {
        match self.disposition {
            Disposition::GenesisStaged { .. } => MlsCreatorBootstrapState::GenesisStaged,
            Disposition::Ready { .. } => MlsCreatorBootstrapState::Ready,
            Disposition::Rejected { .. } => MlsCreatorBootstrapState::Rejected,
            Disposition::Superseded { .. } => MlsCreatorBootstrapState::Superseded,
            Disposition::Quarantined { .. } => MlsCreatorBootstrapState::Quarantined,
        }
    }
    pub fn intent(&self) -> &MlsCreatorBootstrapIntent {
        &self.intent
    }
    pub fn genesis_event_id(&self) -> &EventId {
        &self.genesis_event_id
    }
    pub fn queue_id(&self) -> &EventId {
        &self.outbound_queue_item_id
    }
    pub fn request(&self) -> Option<&SelfAuthoritySubmitRequestBody> {
        match &self.disposition {
            Disposition::GenesisStaged { request, .. } => Some(request),
            _ => None,
        }
    }
    pub fn epoch_zero(&self) -> Option<&MlsCreatorBootstrapEpochZero> {
        match &self.disposition {
            Disposition::GenesisStaged { epoch_zero, .. } => Some(epoch_zero),
            _ => None,
        }
    }
    pub fn ready_receipt(&self) -> Option<&MlsCreatorBootstrapReadyReceipt> {
        match &self.disposition {
            Disposition::Ready { receipt } => Some(receipt),
            _ => None,
        }
    }
    pub fn superseded_winner(&self) -> Option<&EventId> {
        match &self.disposition {
            Disposition::Superseded {
                winning_genesis_event_id,
            } => Some(winning_genesis_event_id),
            _ => None,
        }
    }
    pub fn quarantine_diagnostic(&self) -> Option<&str> {
        match &self.disposition {
            Disposition::Quarantined { diagnostic, .. } => Some(diagnostic),
            _ => None,
        }
    }
    pub fn rejection(&self) -> Option<&str> {
        match &self.disposition {
            Disposition::Rejected { error_code } => Some(error_code),
            _ => None,
        }
    }
    fn close(&mut self, disposition: Disposition) -> Result<()> {
        if self.request().is_none() {
            return Err(WireError::Protocol("closed creator attempt".into()));
        }
        let mut next = self.clone();
        next.disposition = disposition;
        next.validate()?;
        *self = next;
        Ok(())
    }
    pub fn reject_zero_write(&mut self, error_code: String) -> Result<()> {
        if matches!(
            error_code.as_str(),
            "mls_activation_irreversible"
                | "temporarily_unavailable"
                | "not_found"
                | "unauthorized"
                | "capability_denied"
                | "forbidden"
        ) {
            return Err(WireError::Protocol("creator outcome unknown".into()));
        }
        self.close(Disposition::Rejected { error_code })
    }
    pub fn supersede(&mut self, winning_genesis_event_id: EventId) -> Result<()> {
        self.close(Disposition::Superseded {
            winning_genesis_event_id,
        })
    }
    pub fn quarantine(&mut self, diagnostic: String) -> Result<()> {
        self.close(Disposition::Quarantined {
            diagnostic,
            recovery: arkret_canonical::canonical_json_bytes(self)?,
        })
    }
    /// The caller verifies authority signatures and persists the bound private checkpoint first.
    pub fn publish_verified(&mut self, commits: Vec<StreamCommit>) -> Result<()> {
        let request = self
            .request()
            .ok_or_else(|| WireError::Protocol("creator is not staged".into()))?;
        match request {
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => {
                use arkret_models_kernel::authority_commit::{
                    AggregateAcceptanceStatus, OrdinaryRealmBootstrapAcceptanceOutcome,
                };
                OrdinaryRealmBootstrapAcceptanceOutcome {
                    unit_kind: unit.unit_kind,
                    status: AggregateAcceptanceStatus::Committed,
                    commits: commits.clone(),
                }
                .validate()?;
                if commits.len() != unit.events.len()
                    || commits
                        .iter()
                        .zip(&unit.events)
                        .any(|(c, e)| c.event_ref != e.event.event_id)
                {
                    return Err(WireError::Protocol("founding receipt mismatch".into()));
                }
            }
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
                use arkret_models_kernel::authority_commit::{
                    AggregateAcceptanceStatus, DirectConversationFoundingAcceptanceOutcome,
                };
                DirectConversationFoundingAcceptanceOutcome {
                    unit_kind: unit.unit_kind,
                    status: AggregateAcceptanceStatus::Committed,
                    commits: commits.clone().try_into().map_err(|_| {
                        WireError::Protocol("Direct founding requires five commits".into())
                    })?,
                }
                .validate()?;
                if commits
                    .iter()
                    .zip(&unit.events)
                    .any(|(c, e)| c.event_ref != e.event.event_id)
                {
                    return Err(WireError::Protocol(
                        "Direct founding receipt mismatch".into(),
                    ));
                }
            }
            SelfAuthoritySubmitRequestBody::Event(_) if commits.len() == 1 => {}
            _ => return Err(WireError::Protocol("wrong creator receipt".into())),
        }
        for commit in &commits {
            commit.validate_shape()?;
            commit.validate_content_address()?;
            if commit.stream_ref.realm_id() != self.intent.effective_scope.realm_id() {
                return Err(WireError::Protocol("wrong creator receipt stream".into()));
            }
        }
        self.close(Disposition::Ready {
            receipt: MlsCreatorBootstrapReadyReceipt {
                effective_scope: self.intent.effective_scope.clone(),
                accepted_genesis_event_id: self.genesis_event_id.clone(),
                commits,
            },
        })
    }
}
