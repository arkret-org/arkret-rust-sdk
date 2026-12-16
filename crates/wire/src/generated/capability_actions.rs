// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Entries: registered=145

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum CapabilityActionId {
    AgentActionApprove,
    AgentActionReject,
    AgentActionRequest,
    AgentJoin,
    AgentKeyAuthorize,
    AgentKeyRevoke,
    AgentProvisionIdentity,
    AgentPublish,
    AgentReplaceParticipation,
    AppletBotProvision,
    AppletBridgeError,
    AppletConfigure,
    AppletJoin,
    AppletPublish,
    AuditAccessed,
    CallJoin,
    CallModerate,
    CallRecord,
    CallScreenShare,
    CallSignalSend,
    CallTranscribe,
    CapabilityGrant,
    CapabilityRelinquish,
    CapabilityRevoke,
    ConsentReplace,
    ContactScopeUpdate,
    EventRead,
    InviteAccept,
    InviteCancel,
    InviteCreate,
    InviteRevoke,
    KeyBackupActiveSeries,
    MemberCompensateLeave,
    MemberCompensateRemove,
    MemberLeaveOwn,
    MemberRejoinOwn,
    MessageCreate,
    MessageMentionBroadcast,
    MessageRedact,
    MessageRedactOwn,
    MessageRevise,
    MessageReviseOwn,
    MessageStreamSend,
    MlsCommit,
    MlsGenesis,
    MlsHistoryGrant,
    MlsHistoryRecovery,
    MlsHistoryRequest,
    ModerationDecision,
    ModerationDecisionLift,
    ModerationReviewResolve,
    ObjectArchive,
    ObjectRead,
    ObjectReadContent,
    ObjectReadHistory,
    ObjectReadMetadata,
    ObjectRestore,
    ObjectStageSet,
    PinAdd,
    PinRemove,
    PinReorder,
    PolicyAction,
    PolicyManage,
    PolicySet,
    PollClose,
    ReactionAdd,
    ReactionRemove,
    ReactionRemoveOthers,
    ReadCursorAdvance,
    RealmActorAudit,
    RealmActorManage,
    RealmActorManagerChange,
    RealmAdmin,
    RealmAlias,
    RealmArchive,
    RealmAuthorityReset,
    RealmCreate,
    RealmDiscover,
    RealmFreeze,
    RealmGhostAudit,
    RealmGhostCreate,
    RealmGhostProfileUpdate,
    RealmGhostResolve,
    RealmGhostStatusSet,
    RealmGovernanceStationChange,
    RealmLink,
    RealmMediaService,
    RealmMemberOriginRead,
    RealmNotificationAudit,
    RealmOwner,
    RealmOwnerTransfer,
    RealmPlaintextVisibleServices,
    RealmPreviewPolicy,
    RealmProfile,
    RealmSearchPolicy,
    RealmSetDefaultStrand,
    RealmTombstone,
    RealmInviteLinkAccept,
    RealmInviteLinkCreate,
    RealmInviteLinkRevoke,
    ReceiptBroadcast,
    RelationCreate,
    RelationReplace,
    RelationTombstone,
    RelationUpdate,
    RsvpSet,
    SchemaDefine,
    SelfAccountStreamSubscribeV1,
    SelfAgentDeactivate,
    SelfAgentPause,
    SelfAgentResume,
    SelfBlobCommandPresignV1,
    SelfBlobCommandUploadV1,
    SelfBlobResourceGetV1,
    SelfBlobResourceHeadV1,
    SelfCommittedEventReadScanV1,
    SelfCommittedEventStreamSubscribeV1,
    SelfKeysBackupUnlockChallengeCommandIssueV1,
    SelfKeysBackupsCommandUnlockV1,
    SelfKeysBackupsReadListV1,
    SelfKeysBackupsResourceReplaceV1,
    SelfRealmStateSnapshotHeadReadResolveV1,
    SelfRealmStateSnapshotResourceGetV1,
    SidecarEndpointConfirm,
    SidecarEnsure,
    SidecarExchangeControl,
    SidecarWrite,
    SpaceArchive,
    SpaceCreate,
    SpaceParent,
    SpaceRebalanceRanks,
    SpaceRestore,
    SpaceTombstone,
    SpaceUpdate,
    StrandArchive,
    StrandCreate,
    StrandMove,
    StrandRead,
    StrandReorder,
    StrandRestore,
    StrandStageSet,
    StrandTracksUpdate,
    StrandUpdate,
    StrandWatchSet,
    TypingBroadcast,
}

impl CapabilityActionId {
    pub const ALL: &'static [Self] = &[
        Self::AgentActionApprove,
        Self::AgentActionReject,
        Self::AgentActionRequest,
        Self::AgentJoin,
        Self::AgentKeyAuthorize,
        Self::AgentKeyRevoke,
        Self::AgentProvisionIdentity,
        Self::AgentPublish,
        Self::AgentReplaceParticipation,
        Self::AppletBotProvision,
        Self::AppletBridgeError,
        Self::AppletConfigure,
        Self::AppletJoin,
        Self::AppletPublish,
        Self::AuditAccessed,
        Self::CallJoin,
        Self::CallModerate,
        Self::CallRecord,
        Self::CallScreenShare,
        Self::CallSignalSend,
        Self::CallTranscribe,
        Self::CapabilityGrant,
        Self::CapabilityRelinquish,
        Self::CapabilityRevoke,
        Self::ConsentReplace,
        Self::ContactScopeUpdate,
        Self::EventRead,
        Self::InviteAccept,
        Self::InviteCancel,
        Self::InviteCreate,
        Self::InviteRevoke,
        Self::KeyBackupActiveSeries,
        Self::MemberCompensateLeave,
        Self::MemberCompensateRemove,
        Self::MemberLeaveOwn,
        Self::MemberRejoinOwn,
        Self::MessageCreate,
        Self::MessageMentionBroadcast,
        Self::MessageRedact,
        Self::MessageRedactOwn,
        Self::MessageRevise,
        Self::MessageReviseOwn,
        Self::MessageStreamSend,
        Self::MlsCommit,
        Self::MlsGenesis,
        Self::MlsHistoryGrant,
        Self::MlsHistoryRecovery,
        Self::MlsHistoryRequest,
        Self::ModerationDecision,
        Self::ModerationDecisionLift,
        Self::ModerationReviewResolve,
        Self::ObjectArchive,
        Self::ObjectRead,
        Self::ObjectReadContent,
        Self::ObjectReadHistory,
        Self::ObjectReadMetadata,
        Self::ObjectRestore,
        Self::ObjectStageSet,
        Self::PinAdd,
        Self::PinRemove,
        Self::PinReorder,
        Self::PolicyAction,
        Self::PolicyManage,
        Self::PolicySet,
        Self::PollClose,
        Self::ReactionAdd,
        Self::ReactionRemove,
        Self::ReactionRemoveOthers,
        Self::ReadCursorAdvance,
        Self::RealmActorAudit,
        Self::RealmActorManage,
        Self::RealmActorManagerChange,
        Self::RealmAdmin,
        Self::RealmAlias,
        Self::RealmArchive,
        Self::RealmAuthorityReset,
        Self::RealmCreate,
        Self::RealmDiscover,
        Self::RealmFreeze,
        Self::RealmGhostAudit,
        Self::RealmGhostCreate,
        Self::RealmGhostProfileUpdate,
        Self::RealmGhostResolve,
        Self::RealmGhostStatusSet,
        Self::RealmGovernanceStationChange,
        Self::RealmLink,
        Self::RealmMediaService,
        Self::RealmMemberOriginRead,
        Self::RealmNotificationAudit,
        Self::RealmOwner,
        Self::RealmOwnerTransfer,
        Self::RealmPlaintextVisibleServices,
        Self::RealmPreviewPolicy,
        Self::RealmProfile,
        Self::RealmSearchPolicy,
        Self::RealmSetDefaultStrand,
        Self::RealmTombstone,
        Self::RealmInviteLinkAccept,
        Self::RealmInviteLinkCreate,
        Self::RealmInviteLinkRevoke,
        Self::ReceiptBroadcast,
        Self::RelationCreate,
        Self::RelationReplace,
        Self::RelationTombstone,
        Self::RelationUpdate,
        Self::RsvpSet,
        Self::SchemaDefine,
        Self::SelfAccountStreamSubscribeV1,
        Self::SelfAgentDeactivate,
        Self::SelfAgentPause,
        Self::SelfAgentResume,
        Self::SelfBlobCommandPresignV1,
        Self::SelfBlobCommandUploadV1,
        Self::SelfBlobResourceGetV1,
        Self::SelfBlobResourceHeadV1,
        Self::SelfCommittedEventReadScanV1,
        Self::SelfCommittedEventStreamSubscribeV1,
        Self::SelfKeysBackupUnlockChallengeCommandIssueV1,
        Self::SelfKeysBackupsCommandUnlockV1,
        Self::SelfKeysBackupsReadListV1,
        Self::SelfKeysBackupsResourceReplaceV1,
        Self::SelfRealmStateSnapshotHeadReadResolveV1,
        Self::SelfRealmStateSnapshotResourceGetV1,
        Self::SidecarEndpointConfirm,
        Self::SidecarEnsure,
        Self::SidecarExchangeControl,
        Self::SidecarWrite,
        Self::SpaceArchive,
        Self::SpaceCreate,
        Self::SpaceParent,
        Self::SpaceRebalanceRanks,
        Self::SpaceRestore,
        Self::SpaceTombstone,
        Self::SpaceUpdate,
        Self::StrandArchive,
        Self::StrandCreate,
        Self::StrandMove,
        Self::StrandRead,
        Self::StrandReorder,
        Self::StrandRestore,
        Self::StrandStageSet,
        Self::StrandTracksUpdate,
        Self::StrandUpdate,
        Self::StrandWatchSet,
        Self::TypingBroadcast,
    ];

    pub const AGENT_ACTION_APPROVE: &'static str = "ak.agent.action_approve";
    pub const AGENT_ACTION_REJECT: &'static str = "ak.agent.action_reject";
    pub const AGENT_ACTION_REQUEST: &'static str = "ak.agent.action_request";
    pub const AGENT_JOIN: &'static str = "ak.agent.join";
    pub const AGENT_KEY_AUTHORIZE: &'static str = "ak.agent.key.authorize";
    pub const AGENT_KEY_REVOKE: &'static str = "ak.agent.key.revoke";
    pub const AGENT_PROVISION_IDENTITY: &'static str = "ak.agent.provision_identity";
    pub const AGENT_PUBLISH: &'static str = "ak.agent.publish";
    pub const AGENT_REPLACE_PARTICIPATION: &'static str = "ak.agent.replace_participation";
    pub const APPLET_BOT_PROVISION: &'static str = "ak.applet.bot.provision";
    pub const APPLET_BRIDGE_ERROR: &'static str = "ak.applet.bridge_error";
    pub const APPLET_CONFIGURE: &'static str = "ak.applet.configure";
    pub const APPLET_JOIN: &'static str = "ak.applet.join";
    pub const APPLET_PUBLISH: &'static str = "ak.applet.publish";
    pub const AUDIT_ACCESSED: &'static str = "ak.audit.accessed";
    pub const CALL_JOIN: &'static str = "ak.call.join";
    pub const CALL_MODERATE: &'static str = "ak.call.moderate";
    pub const CALL_RECORD: &'static str = "ak.call.record";
    pub const CALL_SCREEN_SHARE: &'static str = "ak.call.screen_share";
    pub const CALL_SIGNAL_SEND: &'static str = "ak.call.signal.send";
    pub const CALL_TRANSCRIBE: &'static str = "ak.call.transcribe";
    pub const CAPABILITY_GRANT: &'static str = "ak.capability.grant";
    pub const CAPABILITY_RELINQUISH: &'static str = "ak.capability.relinquish";
    pub const CAPABILITY_REVOKE: &'static str = "ak.capability.revoke";
    pub const CONSENT_REPLACE: &'static str = "ak.consent.replace";
    pub const CONTACT_SCOPE_UPDATE: &'static str = "ak.contact.scope.update";
    pub const EVENT_READ: &'static str = "ak.event.read";
    pub const INVITE_ACCEPT: &'static str = "ak.invite.accept";
    pub const INVITE_CANCEL: &'static str = "ak.invite.cancel";
    pub const INVITE_CREATE: &'static str = "ak.invite.create";
    pub const INVITE_REVOKE: &'static str = "ak.invite.revoke";
    pub const KEY_BACKUP_ACTIVE_SERIES: &'static str = "ak.key_backup.active_series";
    pub const MEMBER_COMPENSATE_LEAVE: &'static str = "ak.member.compensate.leave";
    pub const MEMBER_COMPENSATE_REMOVE: &'static str = "ak.member.compensate.remove";
    pub const MEMBER_LEAVE_OWN: &'static str = "ak.member.leave.own";
    pub const MEMBER_REJOIN_OWN: &'static str = "ak.member.rejoin.own";
    pub const MESSAGE_CREATE: &'static str = "ak.message.create";
    pub const MESSAGE_MENTION_BROADCAST: &'static str = "ak.message.mention.broadcast";
    pub const MESSAGE_REDACT: &'static str = "ak.message.redact";
    pub const MESSAGE_REDACT_OWN: &'static str = "ak.message.redact.own";
    pub const MESSAGE_REVISE: &'static str = "ak.message.revise";
    pub const MESSAGE_REVISE_OWN: &'static str = "ak.message.revise.own";
    pub const MESSAGE_STREAM_SEND: &'static str = "ak.message.stream.send";
    pub const MLS_COMMIT: &'static str = "ak.mls.commit";
    pub const MLS_GENESIS: &'static str = "ak.mls.genesis";
    pub const MLS_HISTORY_GRANT: &'static str = "ak.mls.history_grant";
    pub const MLS_HISTORY_RECOVERY: &'static str = "ak.mls.history_recovery";
    pub const MLS_HISTORY_REQUEST: &'static str = "ak.mls.history_request";
    pub const MODERATION_DECISION: &'static str = "ak.moderation.decision";
    pub const MODERATION_DECISION_LIFT: &'static str = "ak.moderation.decision.lift";
    pub const MODERATION_REVIEW_RESOLVE: &'static str = "ak.moderation.review.resolve";
    pub const OBJECT_ARCHIVE: &'static str = "ak.object.archive";
    pub const OBJECT_READ: &'static str = "ak.object.read";
    pub const OBJECT_READ_CONTENT: &'static str = "ak.object.read_content";
    pub const OBJECT_READ_HISTORY: &'static str = "ak.object.read_history";
    pub const OBJECT_READ_METADATA: &'static str = "ak.object.read_metadata";
    pub const OBJECT_RESTORE: &'static str = "ak.object.restore";
    pub const OBJECT_STAGE_SET: &'static str = "ak.object.stage.set";
    pub const PIN_ADD: &'static str = "ak.pin.add";
    pub const PIN_REMOVE: &'static str = "ak.pin.remove";
    pub const PIN_REORDER: &'static str = "ak.pin.reorder";
    pub const POLICY_ACTION: &'static str = "ak.policy.action";
    pub const POLICY_MANAGE: &'static str = "ak.policy.manage";
    pub const POLICY_SET: &'static str = "ak.policy.set";
    pub const POLL_CLOSE: &'static str = "ak.poll.close";
    pub const REACTION_ADD: &'static str = "ak.reaction.add";
    pub const REACTION_REMOVE: &'static str = "ak.reaction.remove";
    pub const REACTION_REMOVE_OTHERS: &'static str = "ak.reaction.remove.others";
    pub const READ_CURSOR_ADVANCE: &'static str = "ak.read_cursor.advance";
    pub const REALM_ACTOR_AUDIT: &'static str = "ak.realm.actor.audit";
    pub const REALM_ACTOR_MANAGE: &'static str = "ak.realm.actor.manage";
    pub const REALM_ACTOR_MANAGER_CHANGE: &'static str = "ak.realm.actor.manager.change";
    pub const REALM_ADMIN: &'static str = "ak.realm.admin";
    pub const REALM_ALIAS: &'static str = "ak.realm.alias";
    pub const REALM_ARCHIVE: &'static str = "ak.realm.archive";
    pub const REALM_AUTHORITY_RESET: &'static str = "ak.realm.authority.reset";
    pub const REALM_CREATE: &'static str = "ak.realm.create";
    pub const REALM_DISCOVER: &'static str = "ak.realm.discover";
    pub const REALM_FREEZE: &'static str = "ak.realm.freeze";
    pub const REALM_GHOST_AUDIT: &'static str = "ak.realm.ghost.audit";
    pub const REALM_GHOST_CREATE: &'static str = "ak.realm.ghost.create";
    pub const REALM_GHOST_PROFILE_UPDATE: &'static str = "ak.realm.ghost.profile.update";
    pub const REALM_GHOST_RESOLVE: &'static str = "ak.realm.ghost.resolve";
    pub const REALM_GHOST_STATUS_SET: &'static str = "ak.realm.ghost.status.set";
    pub const REALM_GOVERNANCE_STATION_CHANGE: &'static str = "ak.realm.governance_station.change";
    pub const REALM_LINK: &'static str = "ak.realm.link";
    pub const REALM_MEDIA_SERVICE: &'static str = "ak.realm.media_service";
    pub const REALM_MEMBER_ORIGIN_READ: &'static str = "ak.realm.member_origin.read";
    pub const REALM_NOTIFICATION_AUDIT: &'static str = "ak.realm.notification.audit";
    pub const REALM_OWNER: &'static str = "ak.realm.owner";
    pub const REALM_OWNER_TRANSFER: &'static str = "ak.realm.owner.transfer";
    pub const REALM_PLAINTEXT_VISIBLE_SERVICES: &'static str =
        "ak.realm.plaintext_visible_services";
    pub const REALM_PREVIEW_POLICY: &'static str = "ak.realm.preview_policy";
    pub const REALM_PROFILE: &'static str = "ak.realm.profile";
    pub const REALM_SEARCH_POLICY: &'static str = "ak.realm.search_policy";
    pub const REALM_SET_DEFAULT_STRAND: &'static str = "ak.realm.set_default_strand";
    pub const REALM_TOMBSTONE: &'static str = "ak.realm.tombstone";
    pub const REALM_INVITE_LINK_ACCEPT: &'static str = "ak.realm_invite_link.accept";
    pub const REALM_INVITE_LINK_CREATE: &'static str = "ak.realm_invite_link.create";
    pub const REALM_INVITE_LINK_REVOKE: &'static str = "ak.realm_invite_link.revoke";
    pub const RECEIPT_BROADCAST: &'static str = "ak.receipt.broadcast";
    pub const RELATION_CREATE: &'static str = "ak.relation.create";
    pub const RELATION_REPLACE: &'static str = "ak.relation.replace";
    pub const RELATION_TOMBSTONE: &'static str = "ak.relation.tombstone";
    pub const RELATION_UPDATE: &'static str = "ak.relation.update";
    pub const RSVP_SET: &'static str = "ak.rsvp.set";
    pub const SCHEMA_DEFINE: &'static str = "ak.schema.define";
    pub const SELF_ACCOUNT_STREAM_SUBSCRIBE_V1: &'static str =
        "ak.self.account.stream.subscribe.v1";
    pub const SELF_AGENT_DEACTIVATE: &'static str = "ak.self.agent.deactivate";
    pub const SELF_AGENT_PAUSE: &'static str = "ak.self.agent.pause";
    pub const SELF_AGENT_RESUME: &'static str = "ak.self.agent.resume";
    pub const SELF_BLOB_COMMAND_PRESIGN_V1: &'static str = "ak.self.blob.command.presign.v1";
    pub const SELF_BLOB_COMMAND_UPLOAD_V1: &'static str = "ak.self.blob.command.upload.v1";
    pub const SELF_BLOB_RESOURCE_GET_V1: &'static str = "ak.self.blob.resource.get.v1";
    pub const SELF_BLOB_RESOURCE_HEAD_V1: &'static str = "ak.self.blob.resource.head.v1";
    pub const SELF_COMMITTED_EVENT_READ_SCAN_V1: &'static str =
        "ak.self.committed_event.read.scan.v1";
    pub const SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1: &'static str =
        "ak.self.committed_event.stream.subscribe.v1";
    pub const SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1: &'static str =
        "ak.self.keys.backup.unlock_challenge.command.issue.v1";
    pub const SELF_KEYS_BACKUPS_COMMAND_UNLOCK_V1: &'static str =
        "ak.self.keys.backups.command.unlock.v1";
    pub const SELF_KEYS_BACKUPS_READ_LIST_V1: &'static str = "ak.self.keys.backups.read.list.v1";
    pub const SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1: &'static str =
        "ak.self.keys.backups.resource.replace.v1";
    pub const SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1: &'static str =
        "ak.self.realm_state_snapshot.head.read.resolve.v1";
    pub const SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1: &'static str =
        "ak.self.realm_state_snapshot.resource.get.v1";
    pub const SIDECAR_ENDPOINT_CONFIRM: &'static str = "ak.sidecar.endpoint.confirm";
    pub const SIDECAR_ENSURE: &'static str = "ak.sidecar.ensure";
    pub const SIDECAR_EXCHANGE_CONTROL: &'static str = "ak.sidecar.exchange.control";
    pub const SIDECAR_WRITE: &'static str = "ak.sidecar.write";
    pub const SPACE_ARCHIVE: &'static str = "ak.space.archive";
    pub const SPACE_CREATE: &'static str = "ak.space.create";
    pub const SPACE_PARENT: &'static str = "ak.space.parent";
    pub const SPACE_REBALANCE_RANKS: &'static str = "ak.space.rebalance_ranks";
    pub const SPACE_RESTORE: &'static str = "ak.space.restore";
    pub const SPACE_TOMBSTONE: &'static str = "ak.space.tombstone";
    pub const SPACE_UPDATE: &'static str = "ak.space.update";
    pub const STRAND_ARCHIVE: &'static str = "ak.strand.archive";
    pub const STRAND_CREATE: &'static str = "ak.strand.create";
    pub const STRAND_MOVE: &'static str = "ak.strand.move";
    pub const STRAND_READ: &'static str = "ak.strand.read";
    pub const STRAND_REORDER: &'static str = "ak.strand.reorder";
    pub const STRAND_RESTORE: &'static str = "ak.strand.restore";
    pub const STRAND_STAGE_SET: &'static str = "ak.strand.stage.set";
    pub const STRAND_TRACKS_UPDATE: &'static str = "ak.strand.tracks.update";
    pub const STRAND_UPDATE: &'static str = "ak.strand.update";
    pub const STRAND_WATCH_SET: &'static str = "ak.strand.watch.set";
    pub const TYPING_BROADCAST: &'static str = "ak.typing.broadcast";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentActionApprove => Self::AGENT_ACTION_APPROVE,
            Self::AgentActionReject => Self::AGENT_ACTION_REJECT,
            Self::AgentActionRequest => Self::AGENT_ACTION_REQUEST,
            Self::AgentJoin => Self::AGENT_JOIN,
            Self::AgentKeyAuthorize => Self::AGENT_KEY_AUTHORIZE,
            Self::AgentKeyRevoke => Self::AGENT_KEY_REVOKE,
            Self::AgentProvisionIdentity => Self::AGENT_PROVISION_IDENTITY,
            Self::AgentPublish => Self::AGENT_PUBLISH,
            Self::AgentReplaceParticipation => Self::AGENT_REPLACE_PARTICIPATION,
            Self::AppletBotProvision => Self::APPLET_BOT_PROVISION,
            Self::AppletBridgeError => Self::APPLET_BRIDGE_ERROR,
            Self::AppletConfigure => Self::APPLET_CONFIGURE,
            Self::AppletJoin => Self::APPLET_JOIN,
            Self::AppletPublish => Self::APPLET_PUBLISH,
            Self::AuditAccessed => Self::AUDIT_ACCESSED,
            Self::CallJoin => Self::CALL_JOIN,
            Self::CallModerate => Self::CALL_MODERATE,
            Self::CallRecord => Self::CALL_RECORD,
            Self::CallScreenShare => Self::CALL_SCREEN_SHARE,
            Self::CallSignalSend => Self::CALL_SIGNAL_SEND,
            Self::CallTranscribe => Self::CALL_TRANSCRIBE,
            Self::CapabilityGrant => Self::CAPABILITY_GRANT,
            Self::CapabilityRelinquish => Self::CAPABILITY_RELINQUISH,
            Self::CapabilityRevoke => Self::CAPABILITY_REVOKE,
            Self::ConsentReplace => Self::CONSENT_REPLACE,
            Self::ContactScopeUpdate => Self::CONTACT_SCOPE_UPDATE,
            Self::EventRead => Self::EVENT_READ,
            Self::InviteAccept => Self::INVITE_ACCEPT,
            Self::InviteCancel => Self::INVITE_CANCEL,
            Self::InviteCreate => Self::INVITE_CREATE,
            Self::InviteRevoke => Self::INVITE_REVOKE,
            Self::KeyBackupActiveSeries => Self::KEY_BACKUP_ACTIVE_SERIES,
            Self::MemberCompensateLeave => Self::MEMBER_COMPENSATE_LEAVE,
            Self::MemberCompensateRemove => Self::MEMBER_COMPENSATE_REMOVE,
            Self::MemberLeaveOwn => Self::MEMBER_LEAVE_OWN,
            Self::MemberRejoinOwn => Self::MEMBER_REJOIN_OWN,
            Self::MessageCreate => Self::MESSAGE_CREATE,
            Self::MessageMentionBroadcast => Self::MESSAGE_MENTION_BROADCAST,
            Self::MessageRedact => Self::MESSAGE_REDACT,
            Self::MessageRedactOwn => Self::MESSAGE_REDACT_OWN,
            Self::MessageRevise => Self::MESSAGE_REVISE,
            Self::MessageReviseOwn => Self::MESSAGE_REVISE_OWN,
            Self::MessageStreamSend => Self::MESSAGE_STREAM_SEND,
            Self::MlsCommit => Self::MLS_COMMIT,
            Self::MlsGenesis => Self::MLS_GENESIS,
            Self::MlsHistoryGrant => Self::MLS_HISTORY_GRANT,
            Self::MlsHistoryRecovery => Self::MLS_HISTORY_RECOVERY,
            Self::MlsHistoryRequest => Self::MLS_HISTORY_REQUEST,
            Self::ModerationDecision => Self::MODERATION_DECISION,
            Self::ModerationDecisionLift => Self::MODERATION_DECISION_LIFT,
            Self::ModerationReviewResolve => Self::MODERATION_REVIEW_RESOLVE,
            Self::ObjectArchive => Self::OBJECT_ARCHIVE,
            Self::ObjectRead => Self::OBJECT_READ,
            Self::ObjectReadContent => Self::OBJECT_READ_CONTENT,
            Self::ObjectReadHistory => Self::OBJECT_READ_HISTORY,
            Self::ObjectReadMetadata => Self::OBJECT_READ_METADATA,
            Self::ObjectRestore => Self::OBJECT_RESTORE,
            Self::ObjectStageSet => Self::OBJECT_STAGE_SET,
            Self::PinAdd => Self::PIN_ADD,
            Self::PinRemove => Self::PIN_REMOVE,
            Self::PinReorder => Self::PIN_REORDER,
            Self::PolicyAction => Self::POLICY_ACTION,
            Self::PolicyManage => Self::POLICY_MANAGE,
            Self::PolicySet => Self::POLICY_SET,
            Self::PollClose => Self::POLL_CLOSE,
            Self::ReactionAdd => Self::REACTION_ADD,
            Self::ReactionRemove => Self::REACTION_REMOVE,
            Self::ReactionRemoveOthers => Self::REACTION_REMOVE_OTHERS,
            Self::ReadCursorAdvance => Self::READ_CURSOR_ADVANCE,
            Self::RealmActorAudit => Self::REALM_ACTOR_AUDIT,
            Self::RealmActorManage => Self::REALM_ACTOR_MANAGE,
            Self::RealmActorManagerChange => Self::REALM_ACTOR_MANAGER_CHANGE,
            Self::RealmAdmin => Self::REALM_ADMIN,
            Self::RealmAlias => Self::REALM_ALIAS,
            Self::RealmArchive => Self::REALM_ARCHIVE,
            Self::RealmAuthorityReset => Self::REALM_AUTHORITY_RESET,
            Self::RealmCreate => Self::REALM_CREATE,
            Self::RealmDiscover => Self::REALM_DISCOVER,
            Self::RealmFreeze => Self::REALM_FREEZE,
            Self::RealmGhostAudit => Self::REALM_GHOST_AUDIT,
            Self::RealmGhostCreate => Self::REALM_GHOST_CREATE,
            Self::RealmGhostProfileUpdate => Self::REALM_GHOST_PROFILE_UPDATE,
            Self::RealmGhostResolve => Self::REALM_GHOST_RESOLVE,
            Self::RealmGhostStatusSet => Self::REALM_GHOST_STATUS_SET,
            Self::RealmGovernanceStationChange => Self::REALM_GOVERNANCE_STATION_CHANGE,
            Self::RealmLink => Self::REALM_LINK,
            Self::RealmMediaService => Self::REALM_MEDIA_SERVICE,
            Self::RealmMemberOriginRead => Self::REALM_MEMBER_ORIGIN_READ,
            Self::RealmNotificationAudit => Self::REALM_NOTIFICATION_AUDIT,
            Self::RealmOwner => Self::REALM_OWNER,
            Self::RealmOwnerTransfer => Self::REALM_OWNER_TRANSFER,
            Self::RealmPlaintextVisibleServices => Self::REALM_PLAINTEXT_VISIBLE_SERVICES,
            Self::RealmPreviewPolicy => Self::REALM_PREVIEW_POLICY,
            Self::RealmProfile => Self::REALM_PROFILE,
            Self::RealmSearchPolicy => Self::REALM_SEARCH_POLICY,
            Self::RealmSetDefaultStrand => Self::REALM_SET_DEFAULT_STRAND,
            Self::RealmTombstone => Self::REALM_TOMBSTONE,
            Self::RealmInviteLinkAccept => Self::REALM_INVITE_LINK_ACCEPT,
            Self::RealmInviteLinkCreate => Self::REALM_INVITE_LINK_CREATE,
            Self::RealmInviteLinkRevoke => Self::REALM_INVITE_LINK_REVOKE,
            Self::ReceiptBroadcast => Self::RECEIPT_BROADCAST,
            Self::RelationCreate => Self::RELATION_CREATE,
            Self::RelationReplace => Self::RELATION_REPLACE,
            Self::RelationTombstone => Self::RELATION_TOMBSTONE,
            Self::RelationUpdate => Self::RELATION_UPDATE,
            Self::RsvpSet => Self::RSVP_SET,
            Self::SchemaDefine => Self::SCHEMA_DEFINE,
            Self::SelfAccountStreamSubscribeV1 => Self::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
            Self::SelfAgentDeactivate => Self::SELF_AGENT_DEACTIVATE,
            Self::SelfAgentPause => Self::SELF_AGENT_PAUSE,
            Self::SelfAgentResume => Self::SELF_AGENT_RESUME,
            Self::SelfBlobCommandPresignV1 => Self::SELF_BLOB_COMMAND_PRESIGN_V1,
            Self::SelfBlobCommandUploadV1 => Self::SELF_BLOB_COMMAND_UPLOAD_V1,
            Self::SelfBlobResourceGetV1 => Self::SELF_BLOB_RESOURCE_GET_V1,
            Self::SelfBlobResourceHeadV1 => Self::SELF_BLOB_RESOURCE_HEAD_V1,
            Self::SelfCommittedEventReadScanV1 => Self::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            Self::SelfCommittedEventStreamSubscribeV1 => {
                Self::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1
            }
            Self::SelfKeysBackupUnlockChallengeCommandIssueV1 => {
                Self::SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1
            }
            Self::SelfKeysBackupsCommandUnlockV1 => Self::SELF_KEYS_BACKUPS_COMMAND_UNLOCK_V1,
            Self::SelfKeysBackupsReadListV1 => Self::SELF_KEYS_BACKUPS_READ_LIST_V1,
            Self::SelfKeysBackupsResourceReplaceV1 => Self::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1,
            Self::SelfRealmStateSnapshotHeadReadResolveV1 => {
                Self::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1
            }
            Self::SelfRealmStateSnapshotResourceGetV1 => {
                Self::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1
            }
            Self::SidecarEndpointConfirm => Self::SIDECAR_ENDPOINT_CONFIRM,
            Self::SidecarEnsure => Self::SIDECAR_ENSURE,
            Self::SidecarExchangeControl => Self::SIDECAR_EXCHANGE_CONTROL,
            Self::SidecarWrite => Self::SIDECAR_WRITE,
            Self::SpaceArchive => Self::SPACE_ARCHIVE,
            Self::SpaceCreate => Self::SPACE_CREATE,
            Self::SpaceParent => Self::SPACE_PARENT,
            Self::SpaceRebalanceRanks => Self::SPACE_REBALANCE_RANKS,
            Self::SpaceRestore => Self::SPACE_RESTORE,
            Self::SpaceTombstone => Self::SPACE_TOMBSTONE,
            Self::SpaceUpdate => Self::SPACE_UPDATE,
            Self::StrandArchive => Self::STRAND_ARCHIVE,
            Self::StrandCreate => Self::STRAND_CREATE,
            Self::StrandMove => Self::STRAND_MOVE,
            Self::StrandRead => Self::STRAND_READ,
            Self::StrandReorder => Self::STRAND_REORDER,
            Self::StrandRestore => Self::STRAND_RESTORE,
            Self::StrandStageSet => Self::STRAND_STAGE_SET,
            Self::StrandTracksUpdate => Self::STRAND_TRACKS_UPDATE,
            Self::StrandUpdate => Self::STRAND_UPDATE,
            Self::StrandWatchSet => Self::STRAND_WATCH_SET,
            Self::TypingBroadcast => Self::TYPING_BROADCAST,
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            Self::AGENT_ACTION_APPROVE => Some(Self::AgentActionApprove),
            Self::AGENT_ACTION_REJECT => Some(Self::AgentActionReject),
            Self::AGENT_ACTION_REQUEST => Some(Self::AgentActionRequest),
            Self::AGENT_JOIN => Some(Self::AgentJoin),
            Self::AGENT_KEY_AUTHORIZE => Some(Self::AgentKeyAuthorize),
            Self::AGENT_KEY_REVOKE => Some(Self::AgentKeyRevoke),
            Self::AGENT_PROVISION_IDENTITY => Some(Self::AgentProvisionIdentity),
            Self::AGENT_PUBLISH => Some(Self::AgentPublish),
            Self::AGENT_REPLACE_PARTICIPATION => Some(Self::AgentReplaceParticipation),
            Self::APPLET_BOT_PROVISION => Some(Self::AppletBotProvision),
            Self::APPLET_BRIDGE_ERROR => Some(Self::AppletBridgeError),
            Self::APPLET_CONFIGURE => Some(Self::AppletConfigure),
            Self::APPLET_JOIN => Some(Self::AppletJoin),
            Self::APPLET_PUBLISH => Some(Self::AppletPublish),
            Self::AUDIT_ACCESSED => Some(Self::AuditAccessed),
            Self::CALL_JOIN => Some(Self::CallJoin),
            Self::CALL_MODERATE => Some(Self::CallModerate),
            Self::CALL_RECORD => Some(Self::CallRecord),
            Self::CALL_SCREEN_SHARE => Some(Self::CallScreenShare),
            Self::CALL_SIGNAL_SEND => Some(Self::CallSignalSend),
            Self::CALL_TRANSCRIBE => Some(Self::CallTranscribe),
            Self::CAPABILITY_GRANT => Some(Self::CapabilityGrant),
            Self::CAPABILITY_RELINQUISH => Some(Self::CapabilityRelinquish),
            Self::CAPABILITY_REVOKE => Some(Self::CapabilityRevoke),
            Self::CONSENT_REPLACE => Some(Self::ConsentReplace),
            Self::CONTACT_SCOPE_UPDATE => Some(Self::ContactScopeUpdate),
            Self::EVENT_READ => Some(Self::EventRead),
            Self::INVITE_ACCEPT => Some(Self::InviteAccept),
            Self::INVITE_CANCEL => Some(Self::InviteCancel),
            Self::INVITE_CREATE => Some(Self::InviteCreate),
            Self::INVITE_REVOKE => Some(Self::InviteRevoke),
            Self::KEY_BACKUP_ACTIVE_SERIES => Some(Self::KeyBackupActiveSeries),
            Self::MEMBER_COMPENSATE_LEAVE => Some(Self::MemberCompensateLeave),
            Self::MEMBER_COMPENSATE_REMOVE => Some(Self::MemberCompensateRemove),
            Self::MEMBER_LEAVE_OWN => Some(Self::MemberLeaveOwn),
            Self::MEMBER_REJOIN_OWN => Some(Self::MemberRejoinOwn),
            Self::MESSAGE_CREATE => Some(Self::MessageCreate),
            Self::MESSAGE_MENTION_BROADCAST => Some(Self::MessageMentionBroadcast),
            Self::MESSAGE_REDACT => Some(Self::MessageRedact),
            Self::MESSAGE_REDACT_OWN => Some(Self::MessageRedactOwn),
            Self::MESSAGE_REVISE => Some(Self::MessageRevise),
            Self::MESSAGE_REVISE_OWN => Some(Self::MessageReviseOwn),
            Self::MESSAGE_STREAM_SEND => Some(Self::MessageStreamSend),
            Self::MLS_COMMIT => Some(Self::MlsCommit),
            Self::MLS_GENESIS => Some(Self::MlsGenesis),
            Self::MLS_HISTORY_GRANT => Some(Self::MlsHistoryGrant),
            Self::MLS_HISTORY_RECOVERY => Some(Self::MlsHistoryRecovery),
            Self::MLS_HISTORY_REQUEST => Some(Self::MlsHistoryRequest),
            Self::MODERATION_DECISION => Some(Self::ModerationDecision),
            Self::MODERATION_DECISION_LIFT => Some(Self::ModerationDecisionLift),
            Self::MODERATION_REVIEW_RESOLVE => Some(Self::ModerationReviewResolve),
            Self::OBJECT_ARCHIVE => Some(Self::ObjectArchive),
            Self::OBJECT_READ => Some(Self::ObjectRead),
            Self::OBJECT_READ_CONTENT => Some(Self::ObjectReadContent),
            Self::OBJECT_READ_HISTORY => Some(Self::ObjectReadHistory),
            Self::OBJECT_READ_METADATA => Some(Self::ObjectReadMetadata),
            Self::OBJECT_RESTORE => Some(Self::ObjectRestore),
            Self::OBJECT_STAGE_SET => Some(Self::ObjectStageSet),
            Self::PIN_ADD => Some(Self::PinAdd),
            Self::PIN_REMOVE => Some(Self::PinRemove),
            Self::PIN_REORDER => Some(Self::PinReorder),
            Self::POLICY_ACTION => Some(Self::PolicyAction),
            Self::POLICY_MANAGE => Some(Self::PolicyManage),
            Self::POLICY_SET => Some(Self::PolicySet),
            Self::POLL_CLOSE => Some(Self::PollClose),
            Self::REACTION_ADD => Some(Self::ReactionAdd),
            Self::REACTION_REMOVE => Some(Self::ReactionRemove),
            Self::REACTION_REMOVE_OTHERS => Some(Self::ReactionRemoveOthers),
            Self::READ_CURSOR_ADVANCE => Some(Self::ReadCursorAdvance),
            Self::REALM_ACTOR_AUDIT => Some(Self::RealmActorAudit),
            Self::REALM_ACTOR_MANAGE => Some(Self::RealmActorManage),
            Self::REALM_ACTOR_MANAGER_CHANGE => Some(Self::RealmActorManagerChange),
            Self::REALM_ADMIN => Some(Self::RealmAdmin),
            Self::REALM_ALIAS => Some(Self::RealmAlias),
            Self::REALM_ARCHIVE => Some(Self::RealmArchive),
            Self::REALM_AUTHORITY_RESET => Some(Self::RealmAuthorityReset),
            Self::REALM_CREATE => Some(Self::RealmCreate),
            Self::REALM_DISCOVER => Some(Self::RealmDiscover),
            Self::REALM_FREEZE => Some(Self::RealmFreeze),
            Self::REALM_GHOST_AUDIT => Some(Self::RealmGhostAudit),
            Self::REALM_GHOST_CREATE => Some(Self::RealmGhostCreate),
            Self::REALM_GHOST_PROFILE_UPDATE => Some(Self::RealmGhostProfileUpdate),
            Self::REALM_GHOST_RESOLVE => Some(Self::RealmGhostResolve),
            Self::REALM_GHOST_STATUS_SET => Some(Self::RealmGhostStatusSet),
            Self::REALM_GOVERNANCE_STATION_CHANGE => Some(Self::RealmGovernanceStationChange),
            Self::REALM_LINK => Some(Self::RealmLink),
            Self::REALM_MEDIA_SERVICE => Some(Self::RealmMediaService),
            Self::REALM_MEMBER_ORIGIN_READ => Some(Self::RealmMemberOriginRead),
            Self::REALM_NOTIFICATION_AUDIT => Some(Self::RealmNotificationAudit),
            Self::REALM_OWNER => Some(Self::RealmOwner),
            Self::REALM_OWNER_TRANSFER => Some(Self::RealmOwnerTransfer),
            Self::REALM_PLAINTEXT_VISIBLE_SERVICES => Some(Self::RealmPlaintextVisibleServices),
            Self::REALM_PREVIEW_POLICY => Some(Self::RealmPreviewPolicy),
            Self::REALM_PROFILE => Some(Self::RealmProfile),
            Self::REALM_SEARCH_POLICY => Some(Self::RealmSearchPolicy),
            Self::REALM_SET_DEFAULT_STRAND => Some(Self::RealmSetDefaultStrand),
            Self::REALM_TOMBSTONE => Some(Self::RealmTombstone),
            Self::REALM_INVITE_LINK_ACCEPT => Some(Self::RealmInviteLinkAccept),
            Self::REALM_INVITE_LINK_CREATE => Some(Self::RealmInviteLinkCreate),
            Self::REALM_INVITE_LINK_REVOKE => Some(Self::RealmInviteLinkRevoke),
            Self::RECEIPT_BROADCAST => Some(Self::ReceiptBroadcast),
            Self::RELATION_CREATE => Some(Self::RelationCreate),
            Self::RELATION_REPLACE => Some(Self::RelationReplace),
            Self::RELATION_TOMBSTONE => Some(Self::RelationTombstone),
            Self::RELATION_UPDATE => Some(Self::RelationUpdate),
            Self::RSVP_SET => Some(Self::RsvpSet),
            Self::SCHEMA_DEFINE => Some(Self::SchemaDefine),
            Self::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1 => Some(Self::SelfAccountStreamSubscribeV1),
            Self::SELF_AGENT_DEACTIVATE => Some(Self::SelfAgentDeactivate),
            Self::SELF_AGENT_PAUSE => Some(Self::SelfAgentPause),
            Self::SELF_AGENT_RESUME => Some(Self::SelfAgentResume),
            Self::SELF_BLOB_COMMAND_PRESIGN_V1 => Some(Self::SelfBlobCommandPresignV1),
            Self::SELF_BLOB_COMMAND_UPLOAD_V1 => Some(Self::SelfBlobCommandUploadV1),
            Self::SELF_BLOB_RESOURCE_GET_V1 => Some(Self::SelfBlobResourceGetV1),
            Self::SELF_BLOB_RESOURCE_HEAD_V1 => Some(Self::SelfBlobResourceHeadV1),
            Self::SELF_COMMITTED_EVENT_READ_SCAN_V1 => Some(Self::SelfCommittedEventReadScanV1),
            Self::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1 => {
                Some(Self::SelfCommittedEventStreamSubscribeV1)
            }
            Self::SELF_KEYS_BACKUP_UNLOCK_CHALLENGE_COMMAND_ISSUE_V1 => {
                Some(Self::SelfKeysBackupUnlockChallengeCommandIssueV1)
            }
            Self::SELF_KEYS_BACKUPS_COMMAND_UNLOCK_V1 => Some(Self::SelfKeysBackupsCommandUnlockV1),
            Self::SELF_KEYS_BACKUPS_READ_LIST_V1 => Some(Self::SelfKeysBackupsReadListV1),
            Self::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1 => {
                Some(Self::SelfKeysBackupsResourceReplaceV1)
            }
            Self::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1 => {
                Some(Self::SelfRealmStateSnapshotHeadReadResolveV1)
            }
            Self::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1 => {
                Some(Self::SelfRealmStateSnapshotResourceGetV1)
            }
            Self::SIDECAR_ENDPOINT_CONFIRM => Some(Self::SidecarEndpointConfirm),
            Self::SIDECAR_ENSURE => Some(Self::SidecarEnsure),
            Self::SIDECAR_EXCHANGE_CONTROL => Some(Self::SidecarExchangeControl),
            Self::SIDECAR_WRITE => Some(Self::SidecarWrite),
            Self::SPACE_ARCHIVE => Some(Self::SpaceArchive),
            Self::SPACE_CREATE => Some(Self::SpaceCreate),
            Self::SPACE_PARENT => Some(Self::SpaceParent),
            Self::SPACE_REBALANCE_RANKS => Some(Self::SpaceRebalanceRanks),
            Self::SPACE_RESTORE => Some(Self::SpaceRestore),
            Self::SPACE_TOMBSTONE => Some(Self::SpaceTombstone),
            Self::SPACE_UPDATE => Some(Self::SpaceUpdate),
            Self::STRAND_ARCHIVE => Some(Self::StrandArchive),
            Self::STRAND_CREATE => Some(Self::StrandCreate),
            Self::STRAND_MOVE => Some(Self::StrandMove),
            Self::STRAND_READ => Some(Self::StrandRead),
            Self::STRAND_REORDER => Some(Self::StrandReorder),
            Self::STRAND_RESTORE => Some(Self::StrandRestore),
            Self::STRAND_STAGE_SET => Some(Self::StrandStageSet),
            Self::STRAND_TRACKS_UPDATE => Some(Self::StrandTracksUpdate),
            Self::STRAND_UPDATE => Some(Self::StrandUpdate),
            Self::STRAND_WATCH_SET => Some(Self::StrandWatchSet),
            Self::TYPING_BROADCAST => Some(Self::TypingBroadcast),
            _ => None,
        }
    }
}

impl std::fmt::Display for CapabilityActionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for CapabilityActionId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CapabilityActionId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown capability action id: {raw}")))
    }
}
