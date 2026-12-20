use super::*;

impl MlsCreatorBootstrapRecord {
    /// Convert only an authenticated local record with a valid immutable
    /// intent. This is not a repair: all active getters become unavailable and
    /// the entire original recovery material remains inside the protected vault.
    pub fn quarantine_authenticated_record(
        recovery_record: serde_json::Value,
        recovery_queue_items: Vec<serde_json::Value>,
        invariant: MlsCreatorBootstrapInvariant,
        invariant_detail: String,
        accepted_winner: Option<MlsCreatorBootstrapKnownGenesis>,
        detected_at: arkret_canonical::Timestamp,
    ) -> Result<Self> {
        Self::quarantine_authenticated_records(
            vec![recovery_record],
            recovery_queue_items,
            invariant,
            invariant_detail,
            accepted_winner,
            detected_at,
        )
    }

    /// Collapse conflicting authenticated records for one logical key while
    /// retaining every original. Terminal diagnostics cannot be amended.
    pub fn quarantine_authenticated_records(
        mut recovery_records: Vec<serde_json::Value>,
        recovery_queue_items: Vec<serde_json::Value>,
        invariant: MlsCreatorBootstrapInvariant,
        invariant_detail: String,
        accepted_winner: Option<MlsCreatorBootstrapKnownGenesis>,
        detected_at: arkret_canonical::Timestamp,
    ) -> Result<Self> {
        if recovery_records.is_empty() {
            return Err(WireError::Protocol(
                "quarantine requires original recovery material".into(),
            ));
        }
        let recovery_record = recovery_records.remove(0);
        let intent: MlsCreatorBootstrapIntent =
            serde_json::from_value(recovery_record.get("intent").cloned().ok_or_else(|| {
                WireError::Protocol(
                    "cannot quarantine a record without its authenticated intent".into(),
                )
            })?)?;
        intent.validate()?;
        let last_state = recovery_record
            .get("state")
            .and_then(serde_json::Value::as_str)
            .and_then(arkret_wire::MlsCreatorBootstrapState::from_wire)
            .ok_or_else(|| {
                WireError::Protocol("cannot quarantine an unknown creator state".into())
            })?;
        let (event_id, canonical_bytes_digest, outbound_queue_item_id) =
            MlsCreatorBootstrapQuarantine::signed_coordinates(&recovery_record);
        let diagnostic = MlsCreatorBootstrapQuarantine {
            last_state,
            invariant,
            invariant_detail,
            event_id,
            canonical_bytes_digest,
            outbound_queue_item_id,
            accepted_winner: accepted_winner.map(Box::new),
            reason_code: invariant.reason_code().to_owned(),
            detected_at: arkret_canonical::normalize_timestamp_canonical(detected_at),
            recovery_record: Box::new(recovery_record),
            related_recovery_records: recovery_records,
            recovery_queue_items,
        };
        let next = Self::Quarantined {
            intent: Box::new(intent),
            diagnostic: Box::new(diagnostic),
        };
        next.validate()?;
        Ok(next)
    }

    pub fn quarantine_diagnostic(&self) -> Option<&MlsCreatorBootstrapQuarantine> {
        match self {
            Self::Quarantined { diagnostic, .. } => Some(diagnostic),
            _ => None,
        }
    }

    pub fn accepted_create(&self) -> Option<&MlsCreatorBootstrapAcceptedCreate> {
        match self {
            Self::RealmAccepted {
                accepted_create, ..
            }
            | Self::GovernanceResultPinned {
                accepted_create, ..
            }
            | Self::Epoch0StatePersisted {
                accepted_create, ..
            }
            | Self::GenesisQueued {
                accepted_create, ..
            }
            | Self::GenesisAccepted {
                accepted_create, ..
            }
            | Self::ArtifactsConverged {
                accepted_create, ..
            }
            | Self::Ready {
                accepted_create, ..
            } => Some(accepted_create),
            Self::Superseded {
                loser_record,
                winner,
                ..
            } => loser_record
                .accepted_create()
                .or(Some(&winner.accepted_create)),
            Self::Rejected {
                rejected_record, ..
            } => rejected_record.accepted_create(),
            _ => None,
        }
    }

    pub fn closed_attempts(&self) -> &[MlsCreatorBootstrapRejection] {
        match self {
            Self::GenesisIntentPersisted {
                closed_attempts, ..
            }
            | Self::RealmAccepted {
                closed_attempts, ..
            }
            | Self::GovernanceResultPinned {
                closed_attempts, ..
            }
            | Self::Epoch0StatePersisted {
                closed_attempts, ..
            }
            | Self::GenesisQueued {
                closed_attempts, ..
            }
            | Self::GenesisAccepted {
                closed_attempts, ..
            }
            | Self::ArtifactsConverged {
                closed_attempts, ..
            }
            | Self::Ready {
                closed_attempts, ..
            } => closed_attempts,
            Self::Superseded { loser_record, .. } => loser_record.closed_attempts(),
            Self::Rejected {
                rejected_record, ..
            } => rejected_record.closed_attempts(),
            Self::Quarantined { .. } => &[],
        }
    }

    pub(super) fn diagnostic_queued_genesis(&self) -> Option<&MlsCreatorBootstrapQueuedGenesis> {
        match self {
            Self::Rejected {
                rejected_record, ..
            } => rejected_record.diagnostic_queued_genesis(),
            Self::Superseded { loser_record, .. } => loser_record.diagnostic_queued_genesis(),
            _ => self.queued_genesis(),
        }
    }

    pub fn rejection(&self) -> Option<&MlsCreatorBootstrapRejection> {
        match self {
            Self::Rejected { rejection, .. } => Some(rejection),
            _ => None,
        }
    }

    pub fn reject(&mut self, rejection: MlsCreatorBootstrapRejection) -> Result<()> {
        if let Some(existing) = self.rejection() {
            return if existing == &rejection {
                self.validate()
            } else {
                Err(WireError::Protocol(
                    "cannot replace the original creator rejection".into(),
                ))
            };
        }
        rejection.validate_original(self)?;
        let next = Self::Rejected {
            intent: Box::new(self.intent().clone()),
            rejection: Box::new(rejection),
            rejected_record: Box::new(self.clone()),
        };
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Close the old attempt and carry its tombstone into the next generation
    /// under the same key. Hosts commit this whole replacement atomically.
    pub fn reopen_rejected(&mut self, absence: MlsCreatorBootstrapVerifiedAbsence) -> Result<()> {
        self.validate()?;
        let Self::Rejected {
            intent,
            rejection,
            rejected_record,
        } = self
        else {
            return Err(WireError::Protocol(
                "only a rejected creator attempt may reopen".into(),
            ));
        };
        absence.validate_binding(intent)?;
        if absence
            .accepted_create
            .authority_root
            .same_read(&rejection.last_verified.accepted_create.authority_root)
        {
            return Err(WireError::Protocol(
                "reopening requires a new independently verified absence query".into(),
            ));
        }
        let mut closed_attempts = rejected_record.closed_attempts().to_vec();
        closed_attempts.push((**rejection).clone());
        let next = Self::RealmAccepted {
            intent: intent.clone(),
            closed_attempts,
            accepted_create: absence.accepted_create,
            genesis_absence: absence.current_snapshot,
        };
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn superseded_winner(&self) -> Option<&MlsCreatorBootstrapWinner> {
        match self {
            Self::Superseded { winner, .. } => Some(winner),
            _ => None,
        }
    }

    pub fn supersede(&mut self, winner: MlsCreatorBootstrapWinner) -> Result<()> {
        if let Some(existing) = self.superseded_winner() {
            return if existing == &winner {
                self.validate()
            } else {
                Err(WireError::Protocol(
                    "cannot replace terminal creator winner".into(),
                ))
            };
        }
        if !self
            .state()
            .allowed_exits()
            .contains(&arkret_wire::MlsCreatorBootstrapState::Superseded)
        {
            return Err(WireError::Protocol(
                "creator state has no registered superseded exit".into(),
            ));
        }
        winner.validate_binding(self)?;
        let next = Self::Superseded {
            intent: Box::new(self.intent().clone()),
            loser_genesis: self.diagnostic_queued_genesis().map(|queued| {
                (
                    queued.signed_genesis().event_id().clone(),
                    queued.canonical_bytes_digest.clone(),
                )
            }),
            loser_record: Box::new(self.clone()),
            winner: Box::new(winner),
        };
        next.validate()?;
        *self = next;
        Ok(())
    }
}
