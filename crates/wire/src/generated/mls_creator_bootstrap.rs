// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/mls-creator-bootstrap-transaction-registry.json
// Entries: states=5, transitions=6, state_kinds=4

use serde::{Deserialize, Serialize};

/// Registered disposition of a failed creator invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlsCreatorBootstrapFailureDisposition {
    Quarantined,
    Terminal,
}

impl MlsCreatorBootstrapFailureDisposition {
    pub const ALL: &'static [Self] = &[Self::Quarantined, Self::Terminal];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Terminal => "terminal",
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "quarantined" => Some(Self::Quarantined),
            "terminal" => Some(Self::Terminal),
            _ => None,
        }
    }
}

/// Lifecycle class of one creator MLS Genesis bootstrap state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlsCreatorBootstrapStateKind {
    Progress,
    TerminalAttempt,
    TerminalFailure,
    TerminalSuccess,
}

impl MlsCreatorBootstrapStateKind {
    pub const ALL: &'static [Self] = &[
        Self::Progress,
        Self::TerminalAttempt,
        Self::TerminalFailure,
        Self::TerminalSuccess,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Progress => "progress",
            Self::TerminalAttempt => "terminal_attempt",
            Self::TerminalFailure => "terminal_failure",
            Self::TerminalSuccess => "terminal_success",
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "progress" => Some(Self::Progress),
            "terminal_attempt" => Some(Self::TerminalAttempt),
            "terminal_failure" => Some(Self::TerminalFailure),
            "terminal_success" => Some(Self::TerminalSuccess),
            _ => None,
        }
    }
}

/// Durable state of the single client-local creator MLS Genesis bootstrap
/// transaction, keyed by `(owner_actor_id, effective_scope, operation)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlsCreatorBootstrapState {
    GenesisStaged,
    Ready,
    Rejected,
    Superseded,
    Quarantined,
}

impl MlsCreatorBootstrapState {
    /// Registry order, which is the ordinal order of the state machine.
    pub const ALL: &'static [Self] = &[
        Self::GenesisStaged,
        Self::Ready,
        Self::Rejected,
        Self::Superseded,
        Self::Quarantined,
    ];

    pub const GENESIS_STAGED: &'static str = "genesis_staged";
    pub const READY: &'static str = "ready";
    pub const REJECTED: &'static str = "rejected";
    pub const SUPERSEDED: &'static str = "superseded";
    pub const QUARANTINED: &'static str = "quarantined";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenesisStaged => Self::GENESIS_STAGED,
            Self::Ready => Self::READY,
            Self::Rejected => Self::REJECTED,
            Self::Superseded => Self::SUPERSEDED,
            Self::Quarantined => Self::QUARANTINED,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::GENESIS_STAGED => Some(Self::GenesisStaged),
            Self::READY => Some(Self::Ready),
            Self::REJECTED => Some(Self::Rejected),
            Self::SUPERSEDED => Some(Self::Superseded),
            Self::QUARANTINED => Some(Self::Quarantined),
            _ => None,
        }
    }

    pub fn descriptor(self) -> &'static MlsCreatorBootstrapStateDescriptor {
        &MLS_CREATOR_BOOTSTRAP_STATES[self as usize]
    }

    pub fn ordinal(self) -> u32 {
        self.descriptor().ordinal
    }

    pub fn kind(self) -> MlsCreatorBootstrapStateKind {
        self.descriptor().kind
    }

    pub fn failure_disposition(self) -> MlsCreatorBootstrapFailureDisposition {
        self.descriptor().failure_disposition
    }

    /// States a recoverer may move to from here. A terminal state has none.
    pub fn allowed_exits(self) -> &'static [MlsCreatorBootstrapState] {
        self.descriptor().allowed_exits
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsCreatorBootstrapStateDescriptor {
    pub state: MlsCreatorBootstrapState,
    pub ordinal: u32,
    pub kind: MlsCreatorBootstrapStateKind,
    pub failure_disposition: MlsCreatorBootstrapFailureDisposition,
    pub allowed_exits: &'static [MlsCreatorBootstrapState],
}

pub const MLS_CREATOR_BOOTSTRAP_STATES: &[MlsCreatorBootstrapStateDescriptor] = &[
    MlsCreatorBootstrapStateDescriptor {
        state: MlsCreatorBootstrapState::GenesisStaged,
        ordinal: 1,
        kind: MlsCreatorBootstrapStateKind::Progress,
        failure_disposition: MlsCreatorBootstrapFailureDisposition::Quarantined,
        allowed_exits: &[
            MlsCreatorBootstrapState::Ready,
            MlsCreatorBootstrapState::Rejected,
            MlsCreatorBootstrapState::Superseded,
            MlsCreatorBootstrapState::Quarantined,
        ],
    },
    MlsCreatorBootstrapStateDescriptor {
        state: MlsCreatorBootstrapState::Ready,
        ordinal: 2,
        kind: MlsCreatorBootstrapStateKind::TerminalSuccess,
        failure_disposition: MlsCreatorBootstrapFailureDisposition::Terminal,
        allowed_exits: &[],
    },
    MlsCreatorBootstrapStateDescriptor {
        state: MlsCreatorBootstrapState::Rejected,
        ordinal: 3,
        kind: MlsCreatorBootstrapStateKind::TerminalAttempt,
        failure_disposition: MlsCreatorBootstrapFailureDisposition::Terminal,
        allowed_exits: &[MlsCreatorBootstrapState::GenesisStaged],
    },
    MlsCreatorBootstrapStateDescriptor {
        state: MlsCreatorBootstrapState::Superseded,
        ordinal: 4,
        kind: MlsCreatorBootstrapStateKind::TerminalFailure,
        failure_disposition: MlsCreatorBootstrapFailureDisposition::Terminal,
        allowed_exits: &[],
    },
    MlsCreatorBootstrapStateDescriptor {
        state: MlsCreatorBootstrapState::Quarantined,
        ordinal: 5,
        kind: MlsCreatorBootstrapStateKind::TerminalFailure,
        failure_disposition: MlsCreatorBootstrapFailureDisposition::Terminal,
        allowed_exits: &[],
    },
];

/// The single arrows a recoverer may execute. `from_state` is `None` for
/// the one arrow that creates the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlsCreatorBootstrapTransition {
    AbsentToGenesisStaged,
    GenesisStagedToReady,
    GenesisStagedToRejected,
    GenesisStagedToSuperseded,
    GenesisStagedToQuarantined,
    RejectedToGenesisStaged,
}

impl MlsCreatorBootstrapTransition {
    pub const ALL: &'static [Self] = &[
        Self::AbsentToGenesisStaged,
        Self::GenesisStagedToReady,
        Self::GenesisStagedToRejected,
        Self::GenesisStagedToSuperseded,
        Self::GenesisStagedToQuarantined,
        Self::RejectedToGenesisStaged,
    ];

    pub const ABSENT_TO_GENESIS_STAGED: &'static str = "absent_to_genesis_staged";
    pub const GENESIS_STAGED_TO_READY: &'static str = "genesis_staged_to_ready";
    pub const GENESIS_STAGED_TO_REJECTED: &'static str = "genesis_staged_to_rejected";
    pub const GENESIS_STAGED_TO_SUPERSEDED: &'static str = "genesis_staged_to_superseded";
    pub const GENESIS_STAGED_TO_QUARANTINED: &'static str = "genesis_staged_to_quarantined";
    pub const REJECTED_TO_GENESIS_STAGED: &'static str = "rejected_to_genesis_staged";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbsentToGenesisStaged => Self::ABSENT_TO_GENESIS_STAGED,
            Self::GenesisStagedToReady => Self::GENESIS_STAGED_TO_READY,
            Self::GenesisStagedToRejected => Self::GENESIS_STAGED_TO_REJECTED,
            Self::GenesisStagedToSuperseded => Self::GENESIS_STAGED_TO_SUPERSEDED,
            Self::GenesisStagedToQuarantined => Self::GENESIS_STAGED_TO_QUARANTINED,
            Self::RejectedToGenesisStaged => Self::REJECTED_TO_GENESIS_STAGED,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::ABSENT_TO_GENESIS_STAGED => Some(Self::AbsentToGenesisStaged),
            Self::GENESIS_STAGED_TO_READY => Some(Self::GenesisStagedToReady),
            Self::GENESIS_STAGED_TO_REJECTED => Some(Self::GenesisStagedToRejected),
            Self::GENESIS_STAGED_TO_SUPERSEDED => Some(Self::GenesisStagedToSuperseded),
            Self::GENESIS_STAGED_TO_QUARANTINED => Some(Self::GenesisStagedToQuarantined),
            Self::REJECTED_TO_GENESIS_STAGED => Some(Self::RejectedToGenesisStaged),
            _ => None,
        }
    }

    pub fn descriptor(self) -> &'static MlsCreatorBootstrapTransitionDescriptor {
        &MLS_CREATOR_BOOTSTRAP_TRANSITIONS[self as usize]
    }

    pub fn from_state(self) -> Option<MlsCreatorBootstrapState> {
        self.descriptor().from_state
    }

    pub fn to_state(self) -> MlsCreatorBootstrapState {
        self.descriptor().to_state
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsCreatorBootstrapTransitionDescriptor {
    pub transition: MlsCreatorBootstrapTransition,
    pub from_state: Option<MlsCreatorBootstrapState>,
    pub to_state: MlsCreatorBootstrapState,
}

pub const MLS_CREATOR_BOOTSTRAP_TRANSITIONS: &[MlsCreatorBootstrapTransitionDescriptor] = &[
    MlsCreatorBootstrapTransitionDescriptor {
        transition: MlsCreatorBootstrapTransition::AbsentToGenesisStaged,
        from_state: None,
        to_state: MlsCreatorBootstrapState::GenesisStaged,
    },
    MlsCreatorBootstrapTransitionDescriptor {
        transition: MlsCreatorBootstrapTransition::GenesisStagedToReady,
        from_state: Some(MlsCreatorBootstrapState::GenesisStaged),
        to_state: MlsCreatorBootstrapState::Ready,
    },
    MlsCreatorBootstrapTransitionDescriptor {
        transition: MlsCreatorBootstrapTransition::GenesisStagedToRejected,
        from_state: Some(MlsCreatorBootstrapState::GenesisStaged),
        to_state: MlsCreatorBootstrapState::Rejected,
    },
    MlsCreatorBootstrapTransitionDescriptor {
        transition: MlsCreatorBootstrapTransition::GenesisStagedToSuperseded,
        from_state: Some(MlsCreatorBootstrapState::GenesisStaged),
        to_state: MlsCreatorBootstrapState::Superseded,
    },
    MlsCreatorBootstrapTransitionDescriptor {
        transition: MlsCreatorBootstrapTransition::GenesisStagedToQuarantined,
        from_state: Some(MlsCreatorBootstrapState::GenesisStaged),
        to_state: MlsCreatorBootstrapState::Quarantined,
    },
    MlsCreatorBootstrapTransitionDescriptor {
        transition: MlsCreatorBootstrapTransition::RejectedToGenesisStaged,
        from_state: Some(MlsCreatorBootstrapState::Rejected),
        to_state: MlsCreatorBootstrapState::GenesisStaged,
    },
];

impl std::fmt::Display for MlsCreatorBootstrapFailureDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl Serialize for MlsCreatorBootstrapFailureDisposition {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for MlsCreatorBootstrapFailureDisposition {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown MlsCreatorBootstrapFailureDisposition value: {raw}"
            ))
        })
    }
}
impl std::fmt::Display for MlsCreatorBootstrapStateKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl Serialize for MlsCreatorBootstrapStateKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for MlsCreatorBootstrapStateKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown MlsCreatorBootstrapStateKind value: {raw}"))
        })
    }
}
impl std::fmt::Display for MlsCreatorBootstrapState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl Serialize for MlsCreatorBootstrapState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for MlsCreatorBootstrapState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!("unknown MlsCreatorBootstrapState value: {raw}"))
        })
    }
}
impl std::fmt::Display for MlsCreatorBootstrapTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl Serialize for MlsCreatorBootstrapTransition {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for MlsCreatorBootstrapTransition {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown MlsCreatorBootstrapTransition value: {raw}"
            ))
        })
    }
}
