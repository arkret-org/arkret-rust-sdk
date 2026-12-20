use super::*;

/// Decode the operation from the signed Event kind; add and reorder can have identical payloads.
#[derive(Clone, Debug, PartialEq)]
pub enum PinOperation {
    Add(Box<PinAddPayload>),
    Remove(PinRemovePayload),
    Reorder(PinReorderPayload),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PinAddPayloadWire {
    pub(super) pin_scope: PinScope,
    pub(super) target_ref: String,
    pub(super) rank: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) note: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) encrypted_note: Option<EncryptedEnvelope>,
}

impl<'de> Deserialize<'de> for PinAddPayload {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = PinAddPayloadWire::deserialize(deserializer)?;
        let value = Self {
            pin_scope: wire.pin_scope,
            target_ref: wire.target_ref,
            rank: wire.rank,
            note: wire.note,
            encrypted_note: wire.encrypted_note,
        };
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl PinAddPayload {
    /// Decode a note only after authenticating its original encrypted slot.
    pub fn decode_note_text(bytes: &[u8]) -> Result<&str> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| WireError::Protocol("invalid UTF-8 pin note".into()))?;
        if text.chars().count() > 2048 {
            return Err(WireError::Protocol(
                "pin note exceeds 2048 code points".into(),
            ));
        }
        Ok(text)
    }

    pub fn validate(&self) -> Result<()> {
        validate_pin_target_and_ranks(&self.target_ref, [self.rank.as_str()])?;
        if self.note.is_some() && self.encrypted_note.is_some()
            || self
                .note
                .as_ref()
                .is_some_and(|note| note.chars().count() > 2048)
        {
            return Err(WireError::Protocol(
                "Pin note must be bounded plaintext or one encrypted envelope".into(),
            ));
        }
        if let Some(note) = &self.encrypted_note {
            note.validate_pin_note()?;
        }
        Ok(())
    }
}

impl PinOperation {
    pub fn from_event(event: &arkret_wire::Event) -> Result<Self> {
        Self::from_payload(&event.kind, serde_json::to_value(&event.payload)?)
    }

    /// Decode an accepted projection using the original signed kind.
    pub fn from_payload(kind: &arkret_wire::EventKind, value: Value) -> Result<Self> {
        Ok(match kind {
            arkret_wire::EventKind::PinAdd => Self::Add(serde_json::from_value(value)?),
            arkret_wire::EventKind::PinRemove => Self::Remove(serde_json::from_value(value)?),
            arkret_wire::EventKind::PinReorder => Self::Reorder(serde_json::from_value(value)?),
            _ => return Err(WireError::Protocol("expected a Pin Event".into())),
        })
    }

    pub fn pin_scope(&self) -> &PinScope {
        match self {
            Self::Add(p) => &p.pin_scope,
            Self::Remove(p) => &p.pin_scope,
            Self::Reorder(p) => &p.pin_scope,
        }
    }
    pub fn target_ref(&self) -> &str {
        match self {
            Self::Add(p) => &p.target_ref,
            Self::Remove(p) => &p.target_ref,
            Self::Reorder(p) => &p.target_ref,
        }
    }
    pub fn expected_rank(&self) -> Option<&str> {
        match self {
            Self::Add(_) => None,
            Self::Remove(p) => p.expected_rank.as_deref(),
            Self::Reorder(p) => p.expected_rank.as_deref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinEntry {
    pub target_ref: String,
    pub rank: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub note_source: Option<arkret_wire::CommittedEventRef>,
}

impl PinEntry {
    pub(super) fn sort_key(&self) -> (&str, &str) {
        (&self.rank, &self.target_ref)
    }
}

/// Effective roster from `current-state.schema.json#/$defs/pin_value`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PinCurrentValue {
    pub(super) entries: Vec<PinEntry>,
}

#[derive(Debug, thiserror::Error)]
pub enum PinApplyError {
    #[error("pin_target_not_pinned: reorder requires a pinned target")]
    TargetNotPinned,
    #[error("failed_precondition: pin expected_rank does not match the current target")]
    ExpectedRankMismatch,
    #[error(transparent)]
    Invalid(#[from] WireError),
}

pub(super) fn validate_pin_target_and_ranks<'a>(
    target: &str,
    ranks: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    if !arkret_wire::is_object_ref(target) {
        return Err(WireError::Protocol("invalid Pin target".into()));
    }
    for rank in ranks {
        if !(1..=128).contains(&rank.len())
            || !rank.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(WireError::Protocol("invalid Pin rank".into()));
        }
    }
    Ok(())
}

impl PinCurrentValue {
    pub fn new(entries: Vec<PinEntry>) -> Result<Self> {
        if entries
            .windows(2)
            .any(|pair| pair[0].sort_key() >= pair[1].sort_key())
        {
            return Err(WireError::Protocol("unordered Pin entries".into()));
        }
        let mut targets = BTreeSet::new();
        for entry in &entries {
            validate_pin_target_and_ranks(&entry.target_ref, [entry.rank.as_str()])?;
            if !targets.insert(&entry.target_ref) {
                return Err(WireError::Protocol("duplicate Pin target".into()));
            }
        }
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[PinEntry] {
        &self.entries
    }

    /// Compare two permitted disclosures of the same effective roster revision.
    /// The caller verifies the reader, source and advancing disclosure cut first.
    pub fn validate_disclosure_change(&self, previous: &Self) -> Result<()> {
        let previous: BTreeMap<_, _> = previous
            .entries
            .iter()
            .map(|entry| (entry.target_ref.as_str(), entry))
            .collect();
        for entry in &self.entries {
            if let Some(prior) = previous.get(entry.target_ref.as_str())
                && (entry.rank != prior.rank
                    || matches!((&entry.note_source, &prior.note_source), (Some(new), Some(old)) if new != old))
            {
                return Err(WireError::Protocol(
                    "the same Pin revision changes a disclosed rank or note source".into(),
                ));
            }
        }
        Ok(())
    }

    /// Check note references against the revision and source stream of the enclosing row.
    pub fn validate_at(
        &self,
        stream: &arkret_wire::StreamRef,
        revision: &arkret_wire::CurrentRevision,
    ) -> Result<()> {
        for source in self
            .entries
            .iter()
            .filter_map(|entry| entry.note_source.as_ref())
        {
            if &source.stream_ref != stream
                || source.stream_position > revision.stream_position
                || (source.stream_position == revision.stream_position
                    && source.commit_id != revision.commit_id)
            {
                return Err(WireError::Protocol(
                    "Pin note source outside the row's certified prefix".into(),
                ));
            }
        }
        Ok(())
    }

    /// Apply the next operation for this home in authority commit order. The caller
    /// verifies the Event, its exact Commit source, and the home before invoking the reducer.
    pub fn apply(
        &mut self,
        operation: &PinOperation,
        source: &arkret_wire::CommittedEventRef,
    ) -> std::result::Result<(), PinApplyError> {
        let rank = match operation {
            PinOperation::Add(p) => Some(p.rank.as_str()),
            PinOperation::Remove(_) => None,
            PinOperation::Reorder(p) => Some(p.rank.as_str()),
        };
        validate_pin_target_and_ranks(
            operation.target_ref(),
            rank.into_iter().chain(operation.expected_rank()),
        )?;
        let existing = self
            .entries
            .iter()
            .position(|entry| entry.target_ref == operation.target_ref());
        if matches!(operation, PinOperation::Reorder(_)) && existing.is_none() {
            return Err(PinApplyError::TargetNotPinned);
        }
        if let Some(expected) = operation.expected_rank()
            && existing.is_none_or(|index| self.entries[index].rank != expected)
        {
            return Err(PinApplyError::ExpectedRankMismatch);
        }
        let previous = existing.map(|index| self.entries.remove(index));
        let entry = match operation {
            PinOperation::Add(p) => PinEntry {
                target_ref: p.target_ref.clone(),
                rank: p.rank.clone(),
                note_source: (p.note.is_some() || p.encrypted_note.is_some())
                    .then(|| source.clone()),
            },
            PinOperation::Reorder(p) => PinEntry {
                target_ref: p.target_ref.clone(),
                rank: p.rank.clone(),
                note_source: previous.and_then(|entry| entry.note_source),
            },
            PinOperation::Remove(_) => return Ok(()),
        };
        let index = self
            .entries
            .partition_point(|other| other.sort_key() < entry.sort_key());
        self.entries.insert(index, entry);
        Ok(())
    }
}

impl<'de> Deserialize<'de> for PinCurrentValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            entries: Vec<PinEntry>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.entries).map_err(serde::de::Error::custom)
    }
}
