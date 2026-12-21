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
        if value.get_version_num() != 7 || value.get_variant() != uuid::Variant::RFC4122 {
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
        if uuid.to_string() != raw {
            return Err(serde::de::Error::custom(
                "idempotency_key must be lowercase canonical UUIDv7",
            ));
        }
        Self::new(uuid).map_err(serde::de::Error::custom)
    }
}

#[test]
fn transport_uuid_requires_version_variant_and_canonical_spelling() {
    let key = "0196419b-0000-7000-8000-000000000001";
    let valid: UuidV7 = serde_json::from_value(serde_json::json!(key)).unwrap();
    assert_eq!(valid.as_uuid().to_string(), key);
    for invalid in [
        key.to_uppercase(),
        key.replace('-', ""),
        key.replace("-7", "-4"),
        key.replace("-8", "-0"),
        key.replace("-8", "-c"),
        format!("{key},{key}"),
    ] {
        assert!(serde_json::from_value::<UuidV7>(serde_json::json!(invalid)).is_err());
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

include!("../generated/current_value_projections.rs");

mod selectors;
pub use selectors::*;
