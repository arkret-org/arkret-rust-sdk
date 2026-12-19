//! Current state contracts within the authority commit wire domain.

use super::*;

/// A Pin projection home; this does not define a security boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.PinScope"))
)]
pub enum PinScope {
    Strand { id: StrandId },
    Realm { id: RealmId },
    Space { id: SpaceId },
}

/// Bare UUIDv7 used by HTTP idempotency contracts that intentionally do not
/// allocate an `ak:*` protocol identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct UuidV7(Uuid);

impl UuidV7 {
    pub fn new(value: Uuid) -> Result<Self> {
        if value.get_version_num() != 7 {
            return Err(WireError::Protocol(
                "idempotency_key must be a canonical UUIDv7".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl<'de> Deserialize<'de> for UuidV7 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let uuid = Uuid::parse_str(&raw).map_err(serde::de::Error::custom)?;
        if uuid.to_string() != raw || uuid.get_version_num() != 7 {
            return Err(serde::de::Error::custom(
                "idempotency_key must be lowercase canonical UUIDv7",
            ));
        }
        Ok(Self(uuid))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CurrentRevision"))
)]
pub struct CurrentRevision {
    pub commit_id: StreamCommitId,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub stream_position: u64,
}

/// Registered discriminator of a Realm's organization endorsement current.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmOrganizationRelationship"))
)]
pub enum RealmOrganizationRelationship {
    Owner,
    Governance,
    Sponsor,
    DirectoryCertifier,
}

impl RealmOrganizationRelationship {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Governance => "governance",
            Self::Sponsor => "sponsor",
            Self::DirectoryCertifier => "directory_certifier",
        }
    }
}

/// The sole v1 full MemberIdentity replacement segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.MemberIdentitySegment"))
)]
pub enum MemberIdentitySegment {
    MemberIdentity,
}

/// Closed source identity of a native Sidecar context current result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.SidecarContextRef"))
)]
pub enum SidecarContextRef {
    Relation { relation_id: RelationId },
    Strand { strand_id: StrandId },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmActorStatusGate"))
)]
pub enum RealmActorStatusGate {
    Owner,
    Governance,
}

fn deserialize_realm_actor_selector<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<ActorId, D::Error> {
    let actor = ActorId::deserialize(deserializer)?;
    if actor.as_realm_actor_id().is_none() {
        return Err(serde::de::Error::custom(
            "Realm actor selector requires a Realm ActorId",
        ));
    }
    actor.validate().map_err(serde::de::Error::custom)?;
    Ok(actor)
}

fn deserialize_non_realm_actor_selector<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<ActorId, D::Error> {
    let actor = ActorId::deserialize(deserializer)?;
    if actor.as_realm_actor_id().is_some() {
        return Err(serde::de::Error::custom(
            "key_backup_active_series selector forbids a Realm ActorId",
        ));
    }
    actor.validate().map_err(serde::de::Error::custom)?;
    Ok(actor)
}

/// Closed taxonomy of `ak.realm.link` link kinds (`schemas/event-payload.schema.json`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, std::hash::Hash, Serialize, Deserialize,
)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmLinkKind"))
)]
pub enum RealmLinkKind {
    /// Target Realm is the governing authority for source Realm.
    GovernedBy,
    /// Source Realm may be discovered by member_ids of target Realm.
    DiscoverableFrom,
    /// Source Realm accepts join requests using target Realm membership only
    /// when both Realms have the same current governing Station.
    JoinGateFrom,
    /// Source Realm is a confidential extension of the target Realm.
    ConfidentialExtensionOf,
    /// Source Realm mirrors target Realm's content for replication.
    MirrorOf,
    /// Source Realm was split off from target Realm (governance fork).
    SplitFrom,
    /// Source Realm fully replaces target Realm.
    Replaces,
}

impl RealmLinkKind {
    /// Stable string form used in cell_subject keys and wire payloads.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GovernedBy => "governed_by",
            Self::DiscoverableFrom => "discoverable_from",
            Self::JoinGateFrom => "join_gate_from",
            Self::ConfidentialExtensionOf => "confidential_extension_of",
            Self::MirrorOf => "mirror_of",
            Self::SplitFrom => "split_from",
            Self::Replaces => "replaces",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "governed_by" => Self::GovernedBy,
            "discoverable_from" => Self::DiscoverableFrom,
            "join_gate_from" => Self::JoinGateFrom,
            "confidential_extension_of" => Self::ConfidentialExtensionOf,
            "mirror_of" => Self::MirrorOf,
            "split_from" => Self::SplitFrom,
            "replaces" => Self::Replaces,
            _ => return None,
        })
    }

    /// Full enumeration of canonical link kinds.
    pub fn all() -> &'static [RealmLinkKind] {
        &[
            Self::GovernedBy,
            Self::DiscoverableFrom,
            Self::JoinGateFrom,
            Self::ConfidentialExtensionOf,
            Self::MirrorOf,
            Self::SplitFrom,
            Self::Replaces,
        ]
    }
}

/// Canonical controller-scoped Agent selector slug
/// (`string-profiles.schema.json#/$defs/agent_slug`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, std::hash::Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.AgentSlug"))
)]
pub struct AgentSlug(String);

impl AgentSlug {
    pub fn new(value: impl Into<String>) -> std::result::Result<Self, WireError> {
        let value = value.into();
        crate::validate_canonical_agent_slug(&value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for AgentSlug {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Closed class used by native backup current selectors.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmActorBackupKind"))
)]
pub enum RealmActorBackupKind {
    #[serde(rename = "secret_storage")]
    SecretStorage,
}

#[macro_use]
#[path = "current_selector_schema.rs"]
mod current_selector_schema;

current_selector! {
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CurrentSelector {
    RealmGhostStatus {
        realm_ghost_id: crate::RealmGhostId,
    },
    RealmActorIdentity {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorControl {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorManager {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorStatus {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        gate: RealmActorStatusGate,
    },
    RealmActorDeviceGeneration {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorDeviceAuthorization {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        device_id: DeviceId,
    },
    RealmActorDeviceRevocationProposals {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        device_id: DeviceId,
    },
    RealmActorProfile {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorRecovery {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorKeyBackupActiveSeries {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        effective_scope: ScopeRef,
        backup_kind: RealmActorBackupKind,
    },
    Sidecar {
        realm_id: RealmId,
    },
    SidecarContext {
        realm_id: RealmId,
        source_context_ref: SidecarContextRef,
    },
    SidecarExchangeControls {
        realm_id: RealmId,
        strand_id: StrandId,
    },
    RealmGenesis,
    AppletRegistration {
        applet_id: AppletId,
        service_id: DidCoreId,
    },
    RealmOrganization {
        organization_id: DidCoreId,
        relationship: RealmOrganizationRelationship,
    },
    RealmAuthorityRoot,
    RealmProfile,
    RealmPolicyBundle,
    RealmJoinRule,
    RealmHistoryAccess,
    RealmPreviewPolicy,
    RealmAssetPrivacyPolicy,
    ScopeReadReceiptPolicy,
    RealmTombstone,
    RealmArchive,
    RealmFreeze,
    RealmDiscovery,
    RealmAlias,
    RealmPlaintextVisibleServices,
    RealmSetDefaultStrand,
    Policy {
        policy_id: PolicyId,
    },
    SchemaDefinition {
        schema_id: String,
    },
    Pin {
        pin_scope: PinScope,
    },
    PolicyAction {
        #[serde(flatten)]
        subject: PolicyActionSelector,
    },
    DeviceAuthorization {
        device_id: DeviceId,
    },
    DeviceGeneration,
    DeviceRevocationProposals {
        device_id: DeviceId,
    },
    MemberState {
        actor_id: ActorId,
    },
    MemberIdentityUpdates {
        #[serde(rename = "member_actor_id")]
        member_id: ActorId,
        segment: MemberIdentitySegment,
    },
    /// One canonical Direct Conversation binding inside its own Realm.
    DirectConversationBinding {
        pair_key: Hash,
    },
    AgentKey {
        agent_id: DidCoreId,
        agent_key_id: AgentKeyId,
    },
    AgentStatus {
        agent_id: DidCoreId,
    },
    AgentInteraction {
        agent_account_id: AccountId,
    },
    AgentActionApproval {
        #[serde(deserialize_with = "crate::deserialize_bounded_non_typed_identifier")]
        approval_id: String,
    },
    MimiRoomBinding {
        mimi_room_uri: MimiRoomUri,
    },
    Strand {
        strand_id: StrandId,
    },
    /// One Calendar event occurrence and responder's complete RSVP entry.
    CalendarScheduleSource {
        strand_id: StrandId,
    },
    Rsvp {
        #[serde(rename = "event_strand_id")]
        event_ref: StrandId,
        occurrence: Option<String>,
        responder_actor_id: ActorId,
    },
    /// The registered watch cell is keyed by the complete watcher Actor.
    StrandWatch {
        strand_id: StrandId,
        watcher_actor_id: ActorId,
    },
    StrandPosition {
        board_space_id: SpaceId,
        strand_id: StrandId,
    },
    /// Registered Space metadata current result.
    Space {
        space_id: SpaceId,
    },
    /// Registered structural parent of one Space.
    SpaceParent {
        space_id: SpaceId,
    },
    MessageRevision {
        message_id: MessageId,
    },
    /// The reacted-to object: a reaction set is keyed per target and the
    /// payload carries no other target field
    /// (`current-state.schema.json#/$defs/current_message_reactions`).
    MessageReactions {
        target_ref: crate::ObjectRef,
    },
    Relation {
        primary_conflict_domain: crate::relation::RelationPrimaryConflictDomain,
    },
    CallState {
        call_id: CallId,
    },
    Consent {
        #[serde(rename = "peer_actor_id")]
        peer_id: ActorId,
    },
    CallFocus {
        call_id: CallId,
    },
    CallRoster {
        call_id: CallId,
    },
    CallModeration {
        call_id: CallId,
    },
    CallRecordingState {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    CallRecordingArtifact {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    CallTranscriptState {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    CallTranscriptArtifact {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    RealmMediaService,
    /// The moderated target of `ak.moderation.decision` and its lift
    /// (`current-state.schema.json#/$defs/current_moderation_state`).
    ModerationState {
        target_ref: crate::ObjectRef,
    },
    /// The redacted target of `ak.message.redact` (its `message_id`) or of
    /// `ak.redaction` (its `target_ref`), spelled verbatim
    /// (`current-state.schema.json#/$defs/current_object_redaction`).
    ObjectRedaction {
        target_ref: crate::ObjectRef,
    },
    MlsGroup {
        scope_ref: ScopeRef,
    },
    /// One Capability Grant's complete projection, keyed by its
    /// create-derived id
    /// (`current-state.schema.json#/$defs/current_capability_grant`).
    CapabilityGrant {
        grant_id: GrantId,
    },
    /// One Invite's process-state register
    /// (`current-state.schema.json#/$defs/current_invite_lifecycle`).
    RealmInviteLinkDefinition {
        realm_invite_link_id: arkret_identifiers::RealmInviteLinkId,
    },
    RealmInviteLinkLifecycle {
        realm_invite_link_id: arkret_identifiers::RealmInviteLinkId,
    },
    RealmInviteLinkUse {
        realm_invite_link_id: arkret_identifiers::RealmInviteLinkId,
        subject_account_id: AccountId,
    },
    InviteLifecycle {
        invite_id: InviteId,
    },
    /// One invitee account's live directed-invite slot inside the Realm; the
    /// Realm is the envelope's, so it is not a subject member
    /// (`current-state.schema.json#/$defs/current_invite_live_target`).
    InviteLiveTarget {
        invitee_account_id: AccountId,
    },
    /// One directed Invite's create-locked invitee
    /// (`current-state.schema.json#/$defs/current_invite_directed_invitee`).
    InviteDirectedInvitee {
        invite_id: InviteId,
    },
    /// One global Actor Profile, keyed by its create-derived id
    /// (`current-state.schema.json#/$defs/current_actor_profile`).
    ActorProfile {
        actor_profile_id: ActorProfileId,
    },
    /// One accountability endorsement. The Realm is the result's scope, so it
    /// is not a subject member; the scope set is the normalized exact set its
    /// composite subject digests
    /// (`current-state.schema.json#/$defs/current_identity_accountability`).
    IdentityAccountability {
        issuer_id: DidCoreId,
        subject_id: DidCoreId,
        accountability_scope: AccountabilityScopeSet,
    },
    /// Singleton Realm identity-resolution projection
    /// (`current-state.schema.json#/$defs/current_identity_resolution`).
    IdentityResolution,
    /// Singleton Realm schema projection
    /// (`current-state.schema.json#/$defs/current_realm_schema`).
    RealmSchema,
    /// Cross-Realm governance or discovery link
    /// (`current-state.schema.json#/$defs/current_realm_link`).
    RealmLink {
        target_realm_id: RealmId,
        link_kind: RealmLinkKind,
    },
    /// Agent provisioning lifecycle projection
    /// (`current-state.schema.json#/$defs/current_agent_provisioning`).
    AgentProvisioning {
        agent_id: DidCoreId,
    },
    /// Agent PCR genesis declaration in controller PCR
    /// (`current-state.schema.json#/$defs/current_agent_pcr_genesis_declaration`).
    AgentPcrGenesisDeclaration {
        principal_control_realm_id: RealmId,
    },
    /// Unique controller-scoped Agent selector slug claim
    /// (`current-state.schema.json#/$defs/current_agent_selector_claim`).
    AgentSelectorClaim {
        controller_principal_id: DidCoreId,
        agent_slug: AgentSlug,
    },
    /// Active key-backup series pointer for a non-Realm ActorId
    /// (`current-state.schema.json#/$defs/current_key_backup_active_series`).
    KeyBackupActiveSeries {
        #[serde(deserialize_with = "deserialize_non_realm_actor_selector")]
        actor_id: ActorId,
        backup_kind: RealmActorBackupKind,
    },
    /// Per-Realm ActorProfile override binding
    /// (`current-state.schema.json#/$defs/current_actor_profile_realm_override`).
    ActorProfileRealmOverride {
        actor_profile_id: ActorProfileId,
    },
    /// Singleton Realm search policy projection
    /// (`current-state.schema.json#/$defs/current_realm_search_policy`).
    RealmSearchPolicy,
}
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum FlatCurrentSelector {
    RealmGhostStatus {
        realm_ghost_id: crate::RealmGhostId,
    },
    RealmActorIdentity {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorControl {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorManager {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorStatus {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        gate: RealmActorStatusGate,
    },
    RealmActorDeviceGeneration {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorDeviceAuthorization {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        device_id: DeviceId,
    },
    RealmActorDeviceRevocationProposals {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        device_id: DeviceId,
    },
    RealmActorProfile {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorRecovery {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
    },
    RealmActorKeyBackupActiveSeries {
        #[serde(deserialize_with = "deserialize_realm_actor_selector")]
        actor_id: ActorId,
        effective_scope: ScopeRef,
        backup_kind: RealmActorBackupKind,
    },
    Sidecar {
        realm_id: RealmId,
    },
    SidecarContext {
        realm_id: RealmId,
        source_context_ref: SidecarContextRef,
    },
    SidecarExchangeControls {
        realm_id: RealmId,
        strand_id: StrandId,
    },
    RealmGenesis,
    AppletRegistration {
        applet_id: AppletId,
        service_id: DidCoreId,
    },
    RealmOrganization {
        organization_id: DidCoreId,
        relationship: RealmOrganizationRelationship,
    },
    RealmAuthorityRoot,
    RealmProfile,
    RealmPolicyBundle,
    RealmJoinRule,
    RealmHistoryAccess,
    RealmPreviewPolicy,
    RealmAssetPrivacyPolicy,
    ScopeReadReceiptPolicy {},
    RealmTombstone,
    RealmArchive,
    RealmFreeze,
    RealmDiscovery,
    RealmAlias,
    RealmPlaintextVisibleServices,
    RealmSetDefaultStrand,
    DeviceAuthorization {
        device_id: DeviceId,
    },
    DeviceRevocationProposals {
        device_id: DeviceId,
    },
    MemberState {
        actor_id: ActorId,
    },
    MemberIdentityUpdates {
        #[serde(rename = "member_actor_id")]
        member_id: ActorId,
        segment: MemberIdentitySegment,
    },
    DirectConversationBinding {
        pair_key: Hash,
    },
    AgentKey {
        agent_id: DidCoreId,
        agent_key_id: AgentKeyId,
    },
    AgentStatus {
        agent_id: DidCoreId,
    },
    AgentInteraction {
        agent_account_id: AccountId,
    },
    AgentActionApproval {
        #[serde(deserialize_with = "crate::deserialize_bounded_non_typed_identifier")]
        approval_id: String,
    },
    MimiRoomBinding {
        mimi_room_uri: MimiRoomUri,
    },
    Strand {
        strand_id: StrandId,
    },
    Rsvp {
        #[serde(rename = "event_strand_id")]
        event_ref: StrandId,
        occurrence: Option<String>,
        responder_actor_id: ActorId,
    },
    CalendarScheduleSource {
        strand_id: StrandId,
    },
    StrandWatch {
        strand_id: StrandId,
        watcher_actor_id: ActorId,
    },
    StrandPosition {
        board_space_id: SpaceId,
        strand_id: StrandId,
    },
    Space {
        space_id: SpaceId,
    },
    SpaceParent {
        space_id: SpaceId,
    },
    MessageRevision {
        message_id: MessageId,
    },
    MessageReactions {
        target_ref: crate::ObjectRef,
    },
    Relation {
        primary_conflict_domain: crate::relation::RelationPrimaryConflictDomain,
    },
    CallState {
        call_id: CallId,
    },
    Consent {
        #[serde(rename = "peer_actor_id")]
        peer_id: ActorId,
    },
    CallFocus {
        call_id: CallId,
    },
    CallRoster {
        call_id: CallId,
    },
    CallModeration {
        call_id: CallId,
    },
    CallRecordingState {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    CallRecordingArtifact {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    CallTranscriptState {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    CallTranscriptArtifact {
        call_id: CallId,
        recording_id: CallRecordingId,
    },
    RealmMediaService,
    /// The moderated target of `ak.moderation.decision` and its lift
    /// (`current-state.schema.json#/$defs/current_moderation_state`).
    ModerationState {
        target_ref: crate::ObjectRef,
    },
    /// The redacted target of `ak.message.redact` (its `message_id`) or of
    /// `ak.redaction` (its `target_ref`), spelled verbatim
    /// (`current-state.schema.json#/$defs/current_object_redaction`).
    ObjectRedaction {
        target_ref: crate::ObjectRef,
    },
    MlsGroup {
        scope_ref: ScopeRef,
    },
    /// One Capability Grant's complete projection, keyed by its
    /// create-derived id
    /// (`current-state.schema.json#/$defs/current_capability_grant`).
    CapabilityGrant {
        grant_id: GrantId,
    },
    /// One Invite's process-state register
    /// (`current-state.schema.json#/$defs/current_invite_lifecycle`).
    RealmInviteLinkDefinition {
        realm_invite_link_id: arkret_identifiers::RealmInviteLinkId,
    },
    RealmInviteLinkLifecycle {
        realm_invite_link_id: arkret_identifiers::RealmInviteLinkId,
    },
    RealmInviteLinkUse {
        realm_invite_link_id: arkret_identifiers::RealmInviteLinkId,
        subject_account_id: AccountId,
    },
    InviteLifecycle {
        invite_id: InviteId,
    },
    /// One invitee account's live directed-invite slot inside the Realm; the
    /// Realm is the envelope's, so it is not a subject member
    /// (`current-state.schema.json#/$defs/current_invite_live_target`).
    InviteLiveTarget {
        invitee_account_id: AccountId,
    },
    /// One directed Invite's create-locked invitee
    /// (`current-state.schema.json#/$defs/current_invite_directed_invitee`).
    InviteDirectedInvitee {
        invite_id: InviteId,
    },
    /// One global Actor Profile, keyed by its create-derived id
    /// (`current-state.schema.json#/$defs/current_actor_profile`).
    ActorProfile {
        actor_profile_id: ActorProfileId,
    },
    /// One accountability endorsement. The Realm is the result's scope, so it
    /// is not a subject member; the scope set is the normalized exact set its
    /// composite subject digests
    /// (`current-state.schema.json#/$defs/current_identity_accountability`).
    IdentityAccountability {
        issuer_id: DidCoreId,
        subject_id: DidCoreId,
        accountability_scope: AccountabilityScopeSet,
    },
    IdentityResolution,
    RealmSchema,
    RealmLink {
        target_realm_id: RealmId,
        link_kind: RealmLinkKind,
    },
    AgentProvisioning {
        agent_id: DidCoreId,
    },
    AgentPcrGenesisDeclaration {
        principal_control_realm_id: RealmId,
    },
    AgentSelectorClaim {
        controller_principal_id: DidCoreId,
        agent_slug: AgentSlug,
    },
    KeyBackupActiveSeries {
        #[serde(deserialize_with = "deserialize_non_realm_actor_selector")]
        actor_id: ActorId,
        backup_kind: RealmActorBackupKind,
    },
    ActorProfileRealmOverride {
        actor_profile_id: ActorProfileId,
    },
    RealmSearchPolicy,
}

impl<'de> Deserialize<'de> for CurrentSelector {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut wire = serde_json::Map::<String, Value>::deserialize(deserializer)?;
        match wire.get("kind").and_then(Value::as_str) {
            Some("pin") => {
                wire.remove("kind");
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct PinSelectorSubject {
                    pin_scope: PinScope,
                }
                let subject = serde_json::from_value::<PinSelectorSubject>(Value::Object(wire))
                    .map_err(serde::de::Error::custom)?;
                Ok(Self::Pin {
                    pin_scope: subject.pin_scope,
                })
            }
            Some("schema_definition") => {
                wire.remove("kind");
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct SchemaDefinitionSelectorSubject {
                    schema_id: String,
                }
                let subject =
                    serde_json::from_value::<SchemaDefinitionSelectorSubject>(Value::Object(wire))
                        .map_err(serde::de::Error::custom)?;
                let valid = subject
                    .schema_id
                    .strip_prefix("ak.schema.")
                    .and_then(|name| name.rsplit_once(".v"))
                    .is_some_and(|(name, version)| {
                        !name.is_empty()
                            && name.split('.').all(|segment| {
                                !segment.is_empty()
                                    && segment.bytes().all(|byte| {
                                        byte.is_ascii_lowercase()
                                            || byte.is_ascii_digit()
                                            || byte == b'_'
                                    })
                            })
                            && !version.is_empty()
                            && version.bytes().all(|byte| byte.is_ascii_digit())
                    });
                if !valid {
                    return Err(serde::de::Error::custom(
                        "invalid schema definition subject",
                    ));
                }
                Ok(Self::SchemaDefinition {
                    schema_id: subject.schema_id,
                })
            }
            Some("policy") => {
                wire.remove("kind");
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct PolicySubject {
                    policy_id: PolicyId,
                }
                let subject = serde_json::from_value::<PolicySubject>(Value::Object(wire))
                    .map_err(serde::de::Error::custom)?;
                Ok(Self::Policy {
                    policy_id: subject.policy_id,
                })
            }
            Some("policy_action") => {
                wire.remove("kind");
                let subject = serde_json::from_value::<PolicyActionSelector>(Value::Object(wire))
                    .map_err(serde::de::Error::custom)?;
                Ok(Self::PolicyAction { subject })
            }
            Some("device_generation") => {
                if wire.len() != 1 {
                    return Err(serde::de::Error::custom(
                        "device_generation selector has no subject fields",
                    ));
                }
                Ok(Self::DeviceGeneration)
            }
            Some("rsvp") if !wire.contains_key("occurrence") => Err(serde::de::Error::custom(
                "rsvp selector requires occurrence, including null",
            )),
            Some(
                kind @ ("realm_genesis"
                | "realm_authority_root"
                | "realm_profile"
                | "realm_policy_bundle"
                | "realm_join_rule"
                | "realm_history_access"
                | "realm_preview_policy"
                | "realm_asset_privacy_policy"
                | "realm_tombstone"
                | "realm_archive"
                | "realm_freeze"
                | "realm_discovery"
                | "realm_alias"
                | "realm_plaintext_visible_services"
                | "realm_set_default_strand"
                | "identity_resolution"
                | "realm_schema"
                | "realm_search_policy"),
            ) => {
                if wire.len() != 1 {
                    return Err(serde::de::Error::custom(format!(
                        "{kind} selector has no subject fields"
                    )));
                }
                Ok(match kind {
                    "realm_genesis" => Self::RealmGenesis,
                    "realm_authority_root" => Self::RealmAuthorityRoot,
                    "realm_profile" => Self::RealmProfile,
                    "realm_policy_bundle" => Self::RealmPolicyBundle,
                    "realm_join_rule" => Self::RealmJoinRule,
                    "realm_history_access" => Self::RealmHistoryAccess,
                    "realm_preview_policy" => Self::RealmPreviewPolicy,
                    "realm_asset_privacy_policy" => Self::RealmAssetPrivacyPolicy,
                    "realm_tombstone" => Self::RealmTombstone,
                    "realm_archive" => Self::RealmArchive,
                    "realm_freeze" => Self::RealmFreeze,
                    "realm_discovery" => Self::RealmDiscovery,
                    "realm_alias" => Self::RealmAlias,
                    "realm_plaintext_visible_services" => Self::RealmPlaintextVisibleServices,
                    "realm_set_default_strand" => Self::RealmSetDefaultStrand,
                    "identity_resolution" => Self::IdentityResolution,
                    "realm_schema" => Self::RealmSchema,
                    "realm_search_policy" => Self::RealmSearchPolicy,
                    _ => unreachable!(),
                })
            }
            _ => {
                let flat = serde_json::from_value::<FlatCurrentSelector>(Value::Object(wire))
                    .map_err(serde::de::Error::custom)?;
                Ok(match flat {
                    FlatCurrentSelector::RealmGhostStatus { realm_ghost_id } => {
                        Self::RealmGhostStatus { realm_ghost_id }
                    }
                    FlatCurrentSelector::RealmActorIdentity { actor_id } => {
                        Self::RealmActorIdentity { actor_id }
                    }
                    FlatCurrentSelector::RealmActorControl { actor_id } => {
                        Self::RealmActorControl { actor_id }
                    }
                    FlatCurrentSelector::RealmActorManager { actor_id } => {
                        Self::RealmActorManager { actor_id }
                    }
                    FlatCurrentSelector::RealmActorStatus { actor_id, gate } => {
                        Self::RealmActorStatus { actor_id, gate }
                    }
                    FlatCurrentSelector::RealmActorDeviceGeneration { actor_id } => {
                        Self::RealmActorDeviceGeneration { actor_id }
                    }
                    FlatCurrentSelector::RealmActorDeviceAuthorization {
                        actor_id,
                        device_id,
                    } => Self::RealmActorDeviceAuthorization {
                        actor_id,
                        device_id,
                    },
                    FlatCurrentSelector::RealmActorDeviceRevocationProposals {
                        actor_id,
                        device_id,
                    } => Self::RealmActorDeviceRevocationProposals {
                        actor_id,
                        device_id,
                    },
                    FlatCurrentSelector::RealmActorProfile { actor_id } => {
                        Self::RealmActorProfile { actor_id }
                    }
                    FlatCurrentSelector::RealmActorRecovery { actor_id } => {
                        Self::RealmActorRecovery { actor_id }
                    }
                    FlatCurrentSelector::RealmActorKeyBackupActiveSeries {
                        actor_id,
                        effective_scope,
                        backup_kind,
                    } => {
                        let ActorId::Realm { realm_actor_id } = &actor_id else {
                            return Err(serde::de::Error::custom(
                                "native series requires Realm actor",
                            ));
                        };
                        if !matches!(&effective_scope, ScopeRef::Realm { realm_id } if realm_id == &realm_actor_id.realm_id)
                        {
                            return Err(serde::de::Error::custom(
                                "native series requires the actor's Realm",
                            ));
                        }
                        Self::RealmActorKeyBackupActiveSeries {
                            actor_id,
                            effective_scope,
                            backup_kind,
                        }
                    }
                    FlatCurrentSelector::Sidecar { realm_id } => Self::Sidecar { realm_id },
                    FlatCurrentSelector::SidecarContext {
                        realm_id,
                        source_context_ref,
                    } => Self::SidecarContext {
                        realm_id,
                        source_context_ref,
                    },
                    FlatCurrentSelector::SidecarExchangeControls {
                        realm_id,
                        strand_id,
                    } => Self::SidecarExchangeControls {
                        realm_id,
                        strand_id,
                    },
                    FlatCurrentSelector::RealmGenesis => Self::RealmGenesis,
                    FlatCurrentSelector::AppletRegistration {
                        applet_id,
                        service_id,
                    } => Self::AppletRegistration {
                        applet_id,
                        service_id,
                    },
                    FlatCurrentSelector::RealmOrganization {
                        organization_id,
                        relationship,
                    } => Self::RealmOrganization {
                        organization_id,
                        relationship,
                    },
                    FlatCurrentSelector::RealmAuthorityRoot => Self::RealmAuthorityRoot,
                    FlatCurrentSelector::RealmProfile => Self::RealmProfile,
                    FlatCurrentSelector::RealmPolicyBundle => Self::RealmPolicyBundle,
                    FlatCurrentSelector::RealmJoinRule => Self::RealmJoinRule,
                    FlatCurrentSelector::RealmHistoryAccess => Self::RealmHistoryAccess,
                    FlatCurrentSelector::RealmPreviewPolicy => Self::RealmPreviewPolicy,
                    FlatCurrentSelector::RealmAssetPrivacyPolicy => Self::RealmAssetPrivacyPolicy,
                    FlatCurrentSelector::ScopeReadReceiptPolicy {} => Self::ScopeReadReceiptPolicy,
                    FlatCurrentSelector::RealmTombstone => Self::RealmTombstone,
                    FlatCurrentSelector::RealmArchive => Self::RealmArchive,
                    FlatCurrentSelector::RealmFreeze => Self::RealmFreeze,
                    FlatCurrentSelector::RealmDiscovery => Self::RealmDiscovery,
                    FlatCurrentSelector::RealmAlias => Self::RealmAlias,
                    FlatCurrentSelector::RealmPlaintextVisibleServices => {
                        Self::RealmPlaintextVisibleServices
                    }
                    FlatCurrentSelector::RealmSetDefaultStrand => Self::RealmSetDefaultStrand,
                    FlatCurrentSelector::DeviceAuthorization { device_id } => {
                        Self::DeviceAuthorization { device_id }
                    }
                    FlatCurrentSelector::DeviceRevocationProposals { device_id } => {
                        Self::DeviceRevocationProposals { device_id }
                    }
                    FlatCurrentSelector::MemberState { actor_id } => Self::MemberState { actor_id },
                    FlatCurrentSelector::MemberIdentityUpdates { member_id, segment } => {
                        Self::MemberIdentityUpdates { member_id, segment }
                    }
                    FlatCurrentSelector::DirectConversationBinding { pair_key } => {
                        Self::DirectConversationBinding { pair_key }
                    }
                    FlatCurrentSelector::AgentKey {
                        agent_id,
                        agent_key_id,
                    } => Self::AgentKey {
                        agent_id,
                        agent_key_id,
                    },
                    FlatCurrentSelector::AgentStatus { agent_id } => Self::AgentStatus { agent_id },
                    FlatCurrentSelector::AgentInteraction { agent_account_id } => {
                        Self::AgentInteraction { agent_account_id }
                    }
                    FlatCurrentSelector::AgentActionApproval { approval_id } => {
                        if crate::validate_bounded_non_typed_identifier(&approval_id, 256).is_err()
                        {
                            return Err(serde::de::Error::custom(
                                "Agent confirmation approval_id must be nonempty and outside the ak: namespace",
                            ));
                        }
                        Self::AgentActionApproval { approval_id }
                    }
                    FlatCurrentSelector::MimiRoomBinding { mimi_room_uri } => {
                        Self::MimiRoomBinding { mimi_room_uri }
                    }
                    FlatCurrentSelector::Strand { strand_id } => Self::Strand { strand_id },
                    FlatCurrentSelector::CalendarScheduleSource { strand_id } => {
                        Self::CalendarScheduleSource { strand_id }
                    }
                    FlatCurrentSelector::Rsvp {
                        event_ref,
                        occurrence,
                        responder_actor_id,
                    } => Self::Rsvp {
                        event_ref,
                        occurrence,
                        responder_actor_id,
                    },
                    FlatCurrentSelector::StrandWatch {
                        strand_id,
                        watcher_actor_id,
                    } => Self::StrandWatch {
                        strand_id,
                        watcher_actor_id,
                    },
                    FlatCurrentSelector::StrandPosition {
                        board_space_id,
                        strand_id,
                    } => Self::StrandPosition {
                        board_space_id,
                        strand_id,
                    },
                    FlatCurrentSelector::Space { space_id } => Self::Space { space_id },
                    FlatCurrentSelector::SpaceParent { space_id } => Self::SpaceParent { space_id },
                    FlatCurrentSelector::MessageRevision { message_id } => {
                        Self::MessageRevision { message_id }
                    }
                    FlatCurrentSelector::MessageReactions { target_ref } => {
                        if !crate::is_object_ref(&target_ref) {
                            return Err(serde::de::Error::custom(
                                "message_reactions target_ref is not a formal object_ref",
                            ));
                        }
                        Self::MessageReactions { target_ref }
                    }
                    FlatCurrentSelector::Relation {
                        primary_conflict_domain,
                    } => Self::Relation {
                        primary_conflict_domain,
                    },
                    FlatCurrentSelector::CallState { call_id } => Self::CallState { call_id },
                    FlatCurrentSelector::Consent { peer_id } => Self::Consent { peer_id },
                    FlatCurrentSelector::CallFocus { call_id } => Self::CallFocus { call_id },
                    FlatCurrentSelector::CallRoster { call_id } => Self::CallRoster { call_id },
                    FlatCurrentSelector::CallModeration { call_id } => {
                        Self::CallModeration { call_id }
                    }
                    FlatCurrentSelector::CallRecordingState {
                        call_id,
                        recording_id,
                    } => Self::CallRecordingState {
                        call_id,
                        recording_id,
                    },
                    FlatCurrentSelector::CallRecordingArtifact {
                        call_id,
                        recording_id,
                    } => Self::CallRecordingArtifact {
                        call_id,
                        recording_id,
                    },
                    FlatCurrentSelector::CallTranscriptState {
                        call_id,
                        recording_id,
                    } => Self::CallTranscriptState {
                        call_id,
                        recording_id,
                    },
                    FlatCurrentSelector::CallTranscriptArtifact {
                        call_id,
                        recording_id,
                    } => Self::CallTranscriptArtifact {
                        call_id,
                        recording_id,
                    },
                    FlatCurrentSelector::RealmMediaService => Self::RealmMediaService,
                    FlatCurrentSelector::ModerationState { target_ref } => {
                        Self::ModerationState { target_ref }
                    }
                    FlatCurrentSelector::ObjectRedaction { target_ref } => {
                        Self::ObjectRedaction { target_ref }
                    }
                    FlatCurrentSelector::MlsGroup { scope_ref } => Self::MlsGroup { scope_ref },
                    FlatCurrentSelector::CapabilityGrant { grant_id } => {
                        Self::CapabilityGrant { grant_id }
                    }
                    FlatCurrentSelector::RealmInviteLinkDefinition {
                        realm_invite_link_id,
                    } => Self::RealmInviteLinkDefinition {
                        realm_invite_link_id,
                    },
                    FlatCurrentSelector::RealmInviteLinkLifecycle {
                        realm_invite_link_id,
                    } => Self::RealmInviteLinkLifecycle {
                        realm_invite_link_id,
                    },
                    FlatCurrentSelector::RealmInviteLinkUse {
                        realm_invite_link_id,
                        subject_account_id,
                    } => Self::RealmInviteLinkUse {
                        realm_invite_link_id,
                        subject_account_id,
                    },
                    FlatCurrentSelector::InviteLifecycle { invite_id } => {
                        Self::InviteLifecycle { invite_id }
                    }
                    FlatCurrentSelector::InviteLiveTarget { invitee_account_id } => {
                        Self::InviteLiveTarget { invitee_account_id }
                    }
                    FlatCurrentSelector::InviteDirectedInvitee { invite_id } => {
                        Self::InviteDirectedInvitee { invite_id }
                    }
                    FlatCurrentSelector::ActorProfile { actor_profile_id } => {
                        Self::ActorProfile { actor_profile_id }
                    }
                    FlatCurrentSelector::IdentityAccountability {
                        issuer_id,
                        subject_id,
                        accountability_scope,
                    } => Self::IdentityAccountability {
                        issuer_id,
                        subject_id,
                        accountability_scope,
                    },
                    FlatCurrentSelector::IdentityResolution => Self::IdentityResolution,
                    FlatCurrentSelector::RealmSchema => Self::RealmSchema,
                    FlatCurrentSelector::RealmLink {
                        target_realm_id,
                        link_kind,
                    } => Self::RealmLink {
                        target_realm_id,
                        link_kind,
                    },
                    FlatCurrentSelector::AgentProvisioning { agent_id } => {
                        Self::AgentProvisioning { agent_id }
                    }
                    FlatCurrentSelector::AgentPcrGenesisDeclaration {
                        principal_control_realm_id,
                    } => Self::AgentPcrGenesisDeclaration {
                        principal_control_realm_id,
                    },
                    FlatCurrentSelector::AgentSelectorClaim {
                        controller_principal_id,
                        agent_slug,
                    } => Self::AgentSelectorClaim {
                        controller_principal_id,
                        agent_slug,
                    },
                    FlatCurrentSelector::KeyBackupActiveSeries {
                        actor_id,
                        backup_kind,
                    } => Self::KeyBackupActiveSeries {
                        actor_id,
                        backup_kind,
                    },
                    FlatCurrentSelector::ActorProfileRealmOverride { actor_profile_id } => {
                        Self::ActorProfileRealmOverride { actor_profile_id }
                    }
                    FlatCurrentSelector::RealmSearchPolicy => Self::RealmSearchPolicy,
                })
            }
        }
    }
}

/// The two `policy_action` subject namespaces cannot share one optional-field
/// shape: a Policy's action token and a Realm-local action id have different
/// identities and never coalesce.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.PolicyActionSelector"))
)]
pub enum PolicyActionSelector {
    PolicyRef {
        policy_id: PolicyId,
        action: PolicyActionName,
    },
    RealmAction {
        action_id: RealmPolicyActionId,
    },
}

/// The action token grammar of `policy_action_document.action`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.PolicyActionName"))
)]
pub struct PolicyActionName(String);

impl PolicyActionName {
    pub fn new(value: impl Into<String>) -> std::result::Result<Self, &'static str> {
        let value = value.into();
        let Some(rest) = value.strip_prefix("ak.") else {
            return Err("policy action must start with ak.");
        };
        if rest.split('.').any(|segment| {
            segment.is_empty()
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        }) {
            return Err("policy action has an invalid segment");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for PolicyActionName {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// A Realm-local configuration name, explicitly outside the `ak:` typed-id
/// namespace as required by `non_typed_identifier_floor`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.RealmPolicyActionId"))
)]
pub struct RealmPolicyActionId(String);

impl RealmPolicyActionId {
    pub fn new(value: impl Into<String>) -> std::result::Result<Self, &'static str> {
        let value = value.into();
        if crate::validate_bounded_non_typed_identifier(&value, 256).is_err() {
            return Err(
                "realm action id must be nonempty, at most 256 code points and outside ak: namespace",
            );
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for RealmPolicyActionId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.MembershipState"))
)]
pub enum MembershipState {
    Join,
    Knock,
    Leave,
    Ban,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberStateValue {
    pub membership: MembershipState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsGroupValue {
    pub effective_scope: ScopeRef,
    #[serde(rename = "genesis_event_id")]
    pub genesis_event_ref: EventId,
    pub cipher_suite: crate::NonEmptyString,
    #[serde(rename = "current_mls_commit_event_id")]
    pub current_mls_commit_event_ref: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub current_key_access_revision: u64,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub covered_key_access_revision: u64,
    pub public_tree_ref: crate::BlobRef,
}

/// Closed selector union for snapshot/current reads. Complex domain values
/// remain their canonical schema JSON until their owning model crates expose a
/// dependency-safe shared representation; the owning model crate decodes
/// `value` against the selector's family (for example `message_reactions`
/// through `arkret_models_collaboration::events_payloads::reaction`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CurrentState"))
)]
pub enum CurrentState {
    Value {
        selector: CurrentSelector,
        revision: CurrentRevision,
        value: Value,
    },
}

impl CurrentState {
    /// Produce the canonical current-state value defined by the selector and
    /// the enclosing Realm. A redundant local member must agree with its
    /// context before it can be omitted.
    pub fn compact_for_realm(&self, realm_id: &RealmId) -> Result<Self> {
        self.project_value(realm_id, false)
    }

    /// Reconstruct the local entity from a compact value. Callers may use the
    /// result as authority only after verifying the containing signed object.
    pub fn materialize_for_realm(&self, realm_id: &RealmId) -> Result<Self> {
        self.project_value(realm_id, true)
    }

    fn project_value(&self, realm_id: &RealmId, materialize: bool) -> Result<Self> {
        let Self::Value {
            selector,
            revision,
            value,
        } = self;
        Ok(Self::Value {
            selector: selector.clone(),
            revision: revision.clone(),
            value: selector.project_value(Some(realm_id), value, materialize)?,
        })
    }

    /// Current join revision for this exact Realm and complete actor identity.
    pub fn active_realm_member_revision(
        &self,
        _parent_realm: &RealmId,
        member: &ActorId,
    ) -> Option<CurrentRevision> {
        let Self::Value {
            selector: CurrentSelector::MemberState { actor_id },
            revision,
            value,
        } = self
        else {
            return None;
        };
        (actor_id == member
            && serde_json::from_value::<MemberStateValue>(value.clone())
                .is_ok_and(|current| current.membership == MembershipState::Join))
        .then(|| revision.clone())
    }
}

impl CurrentSelector {
    /// Canonical CAS input for the current value, excluding the revision and selector.
    pub fn compact_value(&self, realm_id: &RealmId, value: &Value) -> Result<Value> {
        self.project_value(Some(realm_id), value, false)
    }

    pub fn state_digest(&self, realm_id: &RealmId, value: &Value) -> Result<Hash> {
        Ok(Hash::new(arkret_canonical::canonical_sha256(
            &self.compact_value(realm_id, value)?,
        )?)?)
    }

    /// Project a current value whose registered restoration paths need only the selector.
    pub fn compact_value_from_selector(&self, value: &Value) -> Result<Value> {
        self.project_value(None, value, false)
    }

    /// Restore a compact value whose registered restoration paths need only the selector.
    pub fn materialize_value_from_selector(&self, value: &Value) -> Result<Value> {
        self.project_value(None, value, true)
    }

    fn project_value(
        &self,
        realm_id: Option<&RealmId>,
        value: &Value,
        materialize: bool,
    ) -> Result<Value> {
        let selector = serde_json::to_value(self)?;
        let kind = selector
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| WireError::Protocol("current selector has no kind".into()))?;
        let kind = if kind == "policy" && value.get("policy_revision").is_some() {
            "recovery_policy"
        } else {
            kind
        };
        let Some(projection) = CURRENT_VALUE_PROJECTIONS
            .iter()
            .find(|row| row.kind == kind)
        else {
            return Ok(value.clone());
        };
        if let Self::Relation {
            primary_conflict_domain,
        } = self
            && let Some(to_ref) = &primary_conflict_domain.to_ref
            && value.get("to_ref") != Some(&serde_json::to_value(to_ref)?)
        {
            return Err(WireError::Protocol(
                "relation target differs from selector".into(),
            ));
        }
        let mut projected = value
            .as_object()
            .cloned()
            .ok_or_else(|| WireError::Protocol("current-state value must be an object".into()))?;
        if materialize {
            projection.validate(&projected)?;
        }
        for (name, source) in projection.restore {
            let expected = match source {
                RestoredMember::Constant(constant) => Value::String((*constant).into()),
                RestoredMember::Realm => serde_json::to_value(realm_id.ok_or_else(|| {
                    WireError::Protocol("current-state projection requires enclosing Realm".into())
                })?)?,
                RestoredMember::Selector(pointer) => {
                    selector.pointer(pointer).cloned().ok_or_else(|| {
                        WireError::Protocol(format!(
                            "current selector omits restoration path {pointer}"
                        ))
                    })?
                }
            };
            if materialize {
                if projected.insert((*name).into(), expected).is_some() {
                    return Err(WireError::Protocol(format!(
                        "compact current-state repeats {name}"
                    )));
                }
            } else if let Some(actual) = projected.remove(*name) {
                if actual != expected {
                    return Err(WireError::Protocol(format!(
                        "current-state {name} differs from context"
                    )));
                }
            } else {
                return Err(WireError::Protocol(format!(
                    "materialized current-state omits {name}"
                )));
            }
        }
        if !materialize {
            projection.validate(&projected)?;
        }
        Ok(Value::Object(projected))
    }
}

enum RestoredMember {
    Constant(&'static str),
    Realm,
    Selector(&'static str),
}

struct CurrentValueProjection {
    kind: &'static str,
    restore: &'static [(&'static str, RestoredMember)],
    allowed: &'static [&'static str],
    required: &'static [&'static str],
    extensions: bool,
}

impl CurrentValueProjection {
    fn validate(&self, value: &serde_json::Map<String, Value>) -> Result<()> {
        if let Some(key) = value.keys().find(|key| {
            !self.allowed.contains(&key.as_str())
                && !(self.extensions && crate::extension_map::is_x_extension_key(key))
        }) {
            return Err(WireError::Protocol(format!(
                "unexpected compact current-state member {key}"
            )));
        }
        if let Some(key) = self.required.iter().find(|key| !value.contains_key(**key)) {
            return Err(WireError::Protocol(format!(
                "compact current-state omits required member {key}"
            )));
        }
        Ok(())
    }
}

include!("../generated/current_value_projections.rs");
