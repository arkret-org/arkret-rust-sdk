use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Discoverability {
    Public,
    Listed,
    Restricted,
    Unlisted,
    InviteOnly,
    Secret,
}

impl Discoverability {
    pub const ALL: [Self; 6] = [
        Self::Public,
        Self::Listed,
        Self::Restricted,
        Self::Unlisted,
        Self::InviteOnly,
        Self::Secret,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Listed => "listed",
            Self::Restricted => "restricted",
            Self::Unlisted => "unlisted",
            Self::InviteOnly => "invite_only",
            Self::Secret => "secret",
        }
    }
}

impl FromStr for Discoverability {
    type Err = DiscoverabilityParseError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|discoverability| discoverability.as_str() == value)
            .ok_or(DiscoverabilityParseError)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoverabilityParseError;

impl fmt::Display for DiscoverabilityParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown discoverability value")
    }
}

impl std::error::Error for DiscoverabilityParseError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinRule {
    Public,
    Invite,
    Knock,
    Restricted,
    KnockRestricted,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum HistoryAccess {
    SinceJoin,
    AllHistoryForCurrentMembers,
}

impl HistoryAccess {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SinceJoin => "since_join",
            Self::AllHistoryForCurrentMembers => "all_history_for_current_members",
        }
    }
}

impl FromStr for HistoryAccess {
    type Err = HistoryAccessParseError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "since_join" => Ok(Self::SinceJoin),
            "all_history_for_current_members" => Ok(Self::AllHistoryForCurrentMembers),
            _ => Err(HistoryAccessParseError),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryAccessParseError;

impl fmt::Display for HistoryAccessParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown history_access value")
    }
}

impl std::error::Error for HistoryAccessParseError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FederationPolicy {
    Open,
    Restricted,
    Closed,
    Quarantine,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityClass {
    Standard,
    HighAssurance,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum EncryptionProfile {
    None,
    MlsRfc9420,
    External,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Organization,
    Team,
    Agent,
    Bot,
    Service,
    // No Device variant: a device is not an actor principal and has no DID of
    // its own. It belongs to a principal, is identified by
    // device_id (ak:device:<uuid>), and uses a verification method under the
    // principal DID. See spec models/actor.md §2.
    Integration,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorStatus {
    Active,
    SoftLoggedOut,
    Locked,
    Suspended,
    Deactivated,
    ErasurePending,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Facet {
    Container,
    Replyable,
    Schedulable,
    Assignable,
    Stateful,
    Rankable,
    Reviewable,
    Notifiable,
    Documentable,
    Renderable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Facets {
    Names(Vec<Facet>),
    Configs(BTreeMap<Facet, Value>),
}

impl Default for Facets {
    fn default() -> Self {
        Self::Names(Vec::new())
    }
}

impl Facets {
    pub fn names(names: impl IntoIterator<Item = Facet>) -> Self {
        Self::Names(names.into_iter().collect())
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Names(names) => names.is_empty(),
            Self::Configs(configs) => configs.is_empty(),
        }
    }

    pub fn contains(&self, facet: &Facet) -> bool {
        match self {
            Self::Names(names) => names.contains(facet),
            Self::Configs(configs) => configs.contains_key(facet),
        }
    }
}

/// Lifecycle state for Strand (and other objects sharing this lattice).
///
/// Round C47 (spec e10b6ad): the `deleted` terminal state was dropped from
/// `strand.schema.json`. Only `redacted` is a
/// terminal state now; `ak.strand.tombstone` / `ak.strand.delete` / equivalent
/// kinds collapse into a single `ak.redaction` event targeting the object.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectState {
    Active,
    Archived,
    Redacted,
}

/// Business progression stage shared by Strand objects.
///
/// This is distinct from physical lifecycle [`ObjectState`]. The stage
/// lattice is mutated only through the dedicated `ak.<object>.stage.set`
/// event family; create payloads must set an initial stage.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectStage {
    Draft,
    Proposed,
    Planned,
    InProgress,
    Blocked,
    Done,
    Cancelled,
    Superseded,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceState {
    Active,
    Archived,
    Tombstoned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationState {
    Active,
    Tombstoned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    Access,
    Encryption,
    Retention,
    Federation,
    Moderation,
    Discoverability,
    Join,
    HistoryAccess,
    PlaintextVisibility,
    Media,
    Applet,
    Agent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
    Quarantine,
    RequireReview,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum AuthorizationDecision {
    Allow,
    SoftDeny,
    HardDeny,
    Quarantine,
    RequireReview,
}

/// Checkpoint freshness classification for revocation-sensitive authz decisions.
/// Spec `AuthorizationCheckResponseBody.freshness_state` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum FreshnessState {
    Fresh,
    Stale,
    Unknown,
}

/// Coarse status of the current governance Station and committed-stream source
/// used to diagnose stale or unknown revocation freshness. Spec
/// `AuthorizationCheckResponseBody.authority_status` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum AuthorityStatus {
    Fresh,
    Lagging,
    Unreachable,
    Unknown,
}

/// The Invite process-state axis, which is also the closed value of the
/// `invite_lifecycle` current state
/// (`current-state.schema.json#/$defs/invite_lifecycle_value`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteState {
    Pending,
    Accepted,
    Rejected,
    Revoked,
    Expired,
}

impl InviteState {
    /// The wire spelling of this state.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    /// Parse the exact wire spelling of one state.
    pub fn from_wire(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Self::Pending,
            "accepted" => Self::Accepted,
            "rejected" => Self::Rejected,
            "revoked" => Self::Revoked,
            "expired" => Self::Expired,
            _ => return None,
        })
    }

    /// Whether this state is one of the four
    /// `event_kind_registry.transition_contracts.invite_lifecycle.terminal_states`.
    /// Every later state-changing Event on a terminal Invite is refused with
    /// `invite_already_terminal` (`zh/models/governance-objects.md` section 5.3).
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    Message,
    Mention,
    Reply,
    Assignment,
    Schedule,
    Invite,
    Reaction,
    Policy,
    Call,
    Applet,
    Agent,
    Moderation,
    System,
}

/// Closed `notification_kind` subset carried by an ordinary source-Event
/// notification projection
/// (`notification.schema.json#/$defs/ordinary_notification_kind`).
///
/// `invite` has its own private Invite delivery carrier and `agent` belongs to
/// the account-artifact branch, so neither participates in the deterministic
/// projection preimage. Keeping the subset as its own type means the exclusion
/// is a compile-time fact of the preimage and of the account-subscribe ordinary
/// row, not a runtime rejection each producer has to remember.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrdinaryNotificationKind {
    Message,
    Mention,
    Reply,
    Assignment,
    Schedule,
    Reaction,
    Policy,
    Call,
    Applet,
    Moderation,
    System,
}

impl From<OrdinaryNotificationKind> for NotificationKind {
    fn from(value: OrdinaryNotificationKind) -> Self {
        match value {
            OrdinaryNotificationKind::Message => Self::Message,
            OrdinaryNotificationKind::Mention => Self::Mention,
            OrdinaryNotificationKind::Reply => Self::Reply,
            OrdinaryNotificationKind::Assignment => Self::Assignment,
            OrdinaryNotificationKind::Schedule => Self::Schedule,
            OrdinaryNotificationKind::Reaction => Self::Reaction,
            OrdinaryNotificationKind::Policy => Self::Policy,
            OrdinaryNotificationKind::Call => Self::Call,
            OrdinaryNotificationKind::Applet => Self::Applet,
            OrdinaryNotificationKind::Moderation => Self::Moderation,
            OrdinaryNotificationKind::System => Self::System,
        }
    }
}

impl TryFrom<&NotificationKind> for OrdinaryNotificationKind {
    type Error = WireError;

    fn try_from(value: &NotificationKind) -> Result<Self> {
        match value {
            NotificationKind::Message => Ok(Self::Message),
            NotificationKind::Mention => Ok(Self::Mention),
            NotificationKind::Reply => Ok(Self::Reply),
            NotificationKind::Assignment => Ok(Self::Assignment),
            NotificationKind::Schedule => Ok(Self::Schedule),
            NotificationKind::Reaction => Ok(Self::Reaction),
            NotificationKind::Policy => Ok(Self::Policy),
            NotificationKind::Call => Ok(Self::Call),
            NotificationKind::Applet => Ok(Self::Applet),
            NotificationKind::Moderation => Ok(Self::Moderation),
            NotificationKind::System => Ok(Self::System),
            NotificationKind::Invite | NotificationKind::Agent => Err(WireError::Protocol(
                "notification category has a dedicated carrier".to_owned(),
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationPriority {
    Low,
    Normal,
    High,
    Urgent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationState {
    Unread,
    Read,
    Dismissed,
    Archived,
}
