use super::*;

impl MlsCreatorBootstrapRecord {
    pub fn governance_evidence(&self) -> Option<&MlsCreatorBootstrapGovernanceEvidence> {
        match self {
            Self::GovernanceResultPinned {
                governance_evidence,
                ..
            }
            | Self::Epoch0StatePersisted {
                governance_evidence,
                ..
            }
            | Self::GenesisQueued {
                governance_evidence,
                ..
            }
            | Self::GenesisAccepted {
                governance_evidence,
                ..
            }
            | Self::ArtifactsConverged {
                governance_evidence,
                ..
            }
            | Self::Ready {
                governance_evidence,
                ..
            } => Some(governance_evidence),
            _ => None,
        }
    }

    pub fn epoch_zero(&self) -> Option<&MlsCreatorBootstrapEpochZero> {
        match self {
            Self::Epoch0StatePersisted { epoch_zero, .. }
            | Self::GenesisQueued { epoch_zero, .. }
            | Self::GenesisAccepted { epoch_zero, .. }
            | Self::ArtifactsConverged { epoch_zero, .. }
            | Self::Ready { epoch_zero, .. } => Some(epoch_zero),
            _ => None,
        }
    }

    pub fn queued_genesis(&self) -> Option<&MlsCreatorBootstrapQueuedGenesis> {
        match self {
            Self::GenesisQueued { queued_genesis, .. }
            | Self::GenesisAccepted { queued_genesis, .. }
            | Self::ArtifactsConverged { queued_genesis, .. }
            | Self::Ready { queued_genesis, .. } => Some(queued_genesis),
            _ => None,
        }
    }

    pub fn accepted_genesis(&self) -> Option<&MlsCreatorBootstrapAcceptedGenesis> {
        match self {
            Self::GenesisAccepted {
                accepted_genesis, ..
            }
            | Self::ArtifactsConverged {
                accepted_genesis, ..
            }
            | Self::Ready {
                accepted_genesis, ..
            } => Some(accepted_genesis),
            _ => None,
        }
    }

    pub fn artifacts(&self) -> Option<&MlsCreatorBootstrapArtifacts> {
        match self {
            Self::ArtifactsConverged { artifacts, .. } | Self::Ready { artifacts, .. } => {
                Some(artifacts)
            }
            _ => None,
        }
    }

    pub fn ready_receipt(&self) -> Option<&MlsCreatorBootstrapReadyReceipt> {
        match self {
            Self::Ready { ready_receipt, .. } => Some(ready_receipt),
            _ => None,
        }
    }

    pub fn converge_artifacts(&mut self, artifacts: MlsCreatorBootstrapArtifacts) -> Result<()> {
        artifacts.validate_binding(self)?;
        if let Some(existing) = self.artifacts() {
            return if existing == &artifacts {
                Ok(())
            } else {
                Err(WireError::Protocol(
                    "cannot replace installed creator artifacts".into(),
                ))
            };
        }
        let Self::GenesisAccepted {
            intent,
            closed_attempts,
            accepted_create,
            genesis_absence,
            governance_evidence,
            epoch_zero,
            queued_genesis,
            accepted_genesis,
        } = self
        else {
            return Err(WireError::Protocol(
                "creator artifact install requires exact accepted Genesis".into(),
            ));
        };
        let next = Self::ArtifactsConverged {
            intent: intent.clone(),
            closed_attempts: closed_attempts.clone(),
            accepted_create: accepted_create.clone(),
            genesis_absence: genesis_absence.clone(),
            governance_evidence: governance_evidence.clone(),
            epoch_zero: epoch_zero.clone(),
            queued_genesis: queued_genesis.clone(),
            accepted_genesis: accepted_genesis.clone(),
            artifacts: Box::new(artifacts),
        };
        let arrow = arkret_wire::MlsCreatorBootstrapTransition::GenesisAcceptedToArtifactsConverged;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "invalid registered creator artifact arrow".into(),
            ));
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn publish_ready(&mut self, ready_receipt: MlsCreatorBootstrapReadyReceipt) -> Result<()> {
        ready_receipt.validate_binding(self)?;
        if let Some(existing) = self.ready_receipt() {
            return if existing == &ready_receipt {
                Ok(())
            } else {
                Err(WireError::Protocol(
                    "cannot replace creator ready receipt".into(),
                ))
            };
        }
        let Self::ArtifactsConverged {
            intent,
            closed_attempts,
            accepted_create,
            genesis_absence,
            governance_evidence,
            epoch_zero,
            queued_genesis,
            accepted_genesis,
            artifacts,
        } = self
        else {
            return Err(WireError::Protocol(
                "creator readiness requires durable artifacts".into(),
            ));
        };
        let next = Self::Ready {
            intent: intent.clone(),
            closed_attempts: closed_attempts.clone(),
            accepted_create: accepted_create.clone(),
            genesis_absence: genesis_absence.clone(),
            governance_evidence: governance_evidence.clone(),
            epoch_zero: epoch_zero.clone(),
            queued_genesis: queued_genesis.clone(),
            accepted_genesis: accepted_genesis.clone(),
            artifacts: artifacts.clone(),
            ready_receipt: Box::new(ready_receipt),
        };
        let arrow = arkret_wire::MlsCreatorBootstrapTransition::ArtifactsConvergedToReady;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "invalid registered creator ready arrow".into(),
            ));
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn accept_genesis(&mut self, accepted: MlsCreatorBootstrapAcceptedGenesis) -> Result<()> {
        if let Some(existing) = self.accepted_genesis() {
            return if existing == &accepted {
                Ok(())
            } else {
                Err(WireError::Protocol(
                    "cannot replace creator accepted Genesis evidence".into(),
                ))
            };
        }
        let Self::GenesisQueued {
            intent,
            closed_attempts,
            accepted_create,
            genesis_absence,
            governance_evidence,
            epoch_zero,
            queued_genesis,
        } = self
        else {
            return Err(WireError::Protocol(
                "creator acceptance requires durable signed original".into(),
            ));
        };
        let next = Self::GenesisAccepted {
            intent: intent.clone(),
            closed_attempts: closed_attempts.clone(),
            accepted_create: accepted_create.clone(),
            genesis_absence: genesis_absence.clone(),
            governance_evidence: governance_evidence.clone(),
            epoch_zero: epoch_zero.clone(),
            queued_genesis: queued_genesis.clone(),
            accepted_genesis: Box::new(accepted),
        };
        let arrow = arkret_wire::MlsCreatorBootstrapTransition::GenesisQueuedToGenesisAccepted;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "invalid registered creator acceptance arrow".into(),
            ));
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn persist_epoch_zero(&mut self, unit: MlsCreatorBootstrapEpochZero) -> Result<()> {
        if let Some(existing) = self.epoch_zero() {
            return if existing == &unit {
                Ok(())
            } else {
                Err(WireError::Protocol(
                    "cannot replace creator epoch-zero recovery material".into(),
                ))
            };
        }
        let Self::GovernanceResultPinned {
            intent,
            closed_attempts,
            accepted_create,
            genesis_absence,
            governance_evidence,
        } = self
        else {
            return Err(WireError::Protocol(
                "creator epoch zero requires durable governance pin".into(),
            ));
        };
        let next = Self::Epoch0StatePersisted {
            intent: intent.clone(),
            closed_attempts: closed_attempts.clone(),
            accepted_create: accepted_create.clone(),
            genesis_absence: genesis_absence.clone(),
            governance_evidence: governance_evidence.clone(),
            epoch_zero: Box::new(unit),
        };
        let arrow = arkret_wire::MlsCreatorBootstrapTransition::GovernanceResultPinnedToEpoch0StatePersisted;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "invalid registered creator epoch-zero arrow".into(),
            ));
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn queue_genesis(&mut self, signed: arkret_wire::AuthoredEvent) -> Result<()> {
        let unit = self.epoch_zero().ok_or_else(|| {
            WireError::Protocol("creator queue requires durable epoch zero".into())
        })?;
        let queued = MlsCreatorBootstrapQueuedGenesis::new(self.intent(), unit, signed)?;
        if let Some(existing) = self.queued_genesis() {
            return if existing == &queued {
                Ok(())
            } else {
                Err(WireError::Protocol(
                    "cannot replace creator signed original".into(),
                ))
            };
        }
        let Self::Epoch0StatePersisted {
            intent,
            closed_attempts,
            accepted_create,
            genesis_absence,
            governance_evidence,
            epoch_zero,
        } = self
        else {
            return Err(WireError::Protocol(
                "creator queue requires the registered epoch-zero state".into(),
            ));
        };
        let next = Self::GenesisQueued {
            intent: intent.clone(),
            closed_attempts: closed_attempts.clone(),
            accepted_create: accepted_create.clone(),
            genesis_absence: genesis_absence.clone(),
            governance_evidence: governance_evidence.clone(),
            epoch_zero: epoch_zero.clone(),
            queued_genesis: Box::new(queued),
        };
        let arrow = arkret_wire::MlsCreatorBootstrapTransition::Epoch0StatePersistedToGenesisQueued;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "invalid registered creator queue arrow".into(),
            ));
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn pin_governance(
        &mut self,
        evidence: MlsCreatorBootstrapGovernanceEvidence,
    ) -> Result<()> {
        evidence.validate_binding(self.intent())?;
        if let Some(existing) = self.governance_evidence() {
            return if existing == &evidence {
                Ok(())
            } else {
                Err(WireError::Protocol(
                    "cannot replace pinned creator governance evidence".into(),
                ))
            };
        }
        let Self::RealmAccepted {
            intent,
            closed_attempts,
            accepted_create,
            genesis_absence,
        } = self
        else {
            return Err(WireError::Protocol(
                "creator governance pin requires durable Realm acceptance".into(),
            ));
        };
        let next = Self::GovernanceResultPinned {
            intent: intent.clone(),
            closed_attempts: closed_attempts.clone(),
            accepted_create: accepted_create.clone(),
            genesis_absence: genesis_absence.clone(),
            governance_evidence: Box::new(evidence),
        };
        let arrow =
            arkret_wire::MlsCreatorBootstrapTransition::RealmAcceptedToGovernanceResultPinned;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "invalid registered creator governance pin arrow".into(),
            ));
        }
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Advance exactly the registered acceptance arrow. Once accepted, retain
    /// the original cut; an idempotent replay cannot replace it with a new one.
    pub fn accept_realm(
        &mut self,
        accepted_create: MlsCreatorBootstrapAcceptedCreate,
        genesis_absence: arkret_wire::RealmStateSnapshot,
    ) -> Result<()> {
        let next = Self::RealmAccepted {
            intent: Box::new(self.intent().clone()),
            closed_attempts: self.closed_attempts().to_vec(),
            accepted_create: Box::new(accepted_create),
            genesis_absence: Box::new(genesis_absence),
        };
        next.validate()?;
        if *self == next {
            return Ok(());
        }
        let arrow =
            arkret_wire::MlsCreatorBootstrapTransition::GenesisIntentPersistedToRealmAccepted;
        if Some(self.state()) != arrow.from_state() || next.state() != arrow.to_state() {
            return Err(WireError::Protocol(
                "creator acceptance cannot replace an immutable durable cut".into(),
            ));
        }
        *self = next;
        Ok(())
    }
}
