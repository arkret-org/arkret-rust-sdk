//! Realm join discovery and bootstrap DTOs.
//!
//! Locator hints are untrusted. A joiner learns the current governance Station
//! only by validating the returned nonce-bound [`RealmAuthorityBundle`] from
//! Realm genesis through every authority handoff.

pub use arkret_wire::{
    AUTHORITY_LOCATOR_HINTS_MAX, AuthorityLocatorSource, RealmJoinCandidate,
    RealmJoinCandidateServiceKind, canonicalize_authority_locator_hints,
    validate_authority_locator_hints,
};
use arkret_wire::{
    AccountId, HistoryAccess, InviteId, JoinRule, RealmAuthorityBundle, RealmId,
    RealmStateSnapshot, RequestId, Result, StreamCommitId, StreamRef, WireError,
};
use serde::{Deserialize, Serialize};

use super::realm_invite_link::RealmInviteLinkProof;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmJoinTarget {
    pub realm_id: RealmId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<InviteId>,
    pub authority_locator_hints: Vec<RealmJoinCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_invite_link_id: Option<arkret_wire::RealmInviteLinkId>,
}

impl RealmJoinTarget {
    pub fn validate(&self) -> Result<()> {
        if self.invite_id.is_some() && self.realm_invite_link_id.is_some() {
            return Err(WireError::Protocol(
                "join target carries two distinct invitation identities".into(),
            ));
        }
        validate_authority_locator_hints(&self.authority_locator_hints)
    }
}

/// Registered `maxLength` of `public_preview.display_name`.
pub const PUBLIC_PREVIEW_DISPLAY_NAME_MAX_CHARS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RealmJoinIntent {
    /// A directed invite carries no bearer credential: the governance Station
    /// authorizes acceptance from its accepted Invite bound to the exact
    /// invitee AccountId and the producer-signed join Event.
    InviteAccept {
        invite_id: InviteId,
    },
    InviteLinkAccept {
        realm_invite_link_id: arkret_wire::RealmInviteLinkId,
    },
    MemberJoin,
    Knock,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmPublicPreview {
    pub realm_id: RealmId,
    pub join_rule: JoinRule,
    pub history_access: HistoryAccess,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl RealmPublicPreview {
    pub fn validate(&self) -> Result<()> {
        if self
            .display_name
            .as_ref()
            .is_some_and(|name| name.chars().count() > PUBLIC_PREVIEW_DISPLAY_NAME_MAX_CHARS)
        {
            return Err(WireError::Protocol(
                "Realm preview display_name exceeds 256 characters".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Binds one preview answer to the exact request that produced it: the
/// echoed request id, the requested Realm on both the preview and the
/// authority bundle, and the governance tenure the preview was answered under.
fn validate_preview_binding(
    request_id: &RequestId,
    realm_id: &RealmId,
    outcome_request_id: &RequestId,
    authority_bundle: &RealmAuthorityBundle,
    preview: &RealmPublicPreview,
) -> Result<()> {
    authority_bundle.validate_shape()?;
    preview.validate()?;
    if outcome_request_id != request_id
        || &preview.realm_id != realm_id
        || &authority_bundle.realm_id != realm_id
        || preview.governance_generation != authority_bundle.current_assertion.current_generation
    {
        return Err(WireError::Protocol(
            "Realm preview does not bind the request and authority bundle".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRealmJoinPreviewRequestBody {
    pub request_id: RequestId,
    pub target: RealmJoinTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof: Option<RealmInviteLinkProof>,
}

impl SelfRealmJoinPreviewRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.target.validate()?;
        if self.target.realm_invite_link_id.is_some() != self.link_proof.is_some() {
            return Err(WireError::Protocol(
                "link preview requires its exact possession proof".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRealmJoinPreviewResponseBody {
    pub request_id: RequestId,
    pub authority_bundle: RealmAuthorityBundle,
    pub preview: RealmPublicPreview,
}

impl SelfRealmJoinPreviewResponseBody {
    pub fn validate_for_request(&self, request: &SelfRealmJoinPreviewRequestBody) -> Result<()> {
        request.validate()?;
        validate_preview_binding(
            &request.request_id,
            &request.target.realm_id,
            &self.request_id,
            &self.authority_bundle,
            &self.preview,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRealmJoinPreviewRequestBody {
    pub request_id: RequestId,
    pub realm_id: RealmId,
    pub requester_account_id: AccountId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<InviteId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_invite_link_id: Option<arkret_wire::RealmInviteLinkId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_proof: Option<RealmInviteLinkProof>,
}

impl PeerRealmJoinPreviewRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.requester_account_id.validate()?;
        if (self.invite_id.is_some() && self.realm_invite_link_id.is_some())
            || self.realm_invite_link_id.is_some() != self.link_proof.is_some()
        {
            return Err(WireError::Protocol(
                "invalid link preview target or possession proof".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRealmJoinPreviewResponseBody {
    pub request_id: RequestId,
    pub preview: RealmPublicPreview,
}

impl PeerRealmJoinPreviewResponseBody {
    /// The caller Station already verified the answering governance Station
    /// with its own nonce-bound authority bundle, so this outcome carries no
    /// bundle; it only has to echo the request and describe the requested Realm.
    pub fn validate_for_request(&self, request: &PeerRealmJoinPreviewRequestBody) -> Result<()> {
        request.validate()?;
        self.preview.validate()?;
        if self.request_id != request.request_id || self.preview.realm_id != request.realm_id {
            return Err(WireError::Protocol(
                "Realm preview does not bind the request".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRealmJoinPrepareRequestBody {
    pub request_id: RequestId,
    pub target: RealmJoinTarget,
    pub intent: RealmJoinIntent,
}

impl SelfRealmJoinPrepareRequestBody {
    /// An `invite_accept` intent must name exactly the invite the target
    /// carries; `member_join` and `knock` are valid with or without one.
    pub fn validate(&self) -> Result<()> {
        self.target.validate()?;
        match &self.intent {
            RealmJoinIntent::InviteLinkAccept {
                realm_invite_link_id,
                ..
            } if self.target.realm_invite_link_id.as_ref() == Some(realm_invite_link_id) => {}
            RealmJoinIntent::InviteLinkAccept { .. } => {
                return Err(WireError::Protocol(
                    "link intent differs from target".into(),
                ));
            }
            _ if self.target.realm_invite_link_id.is_some() => {
                return Err(WireError::Protocol(
                    "link target requires link intent".into(),
                ));
            }
            _ => {}
        }
        if let RealmJoinIntent::InviteAccept { invite_id } = &self.intent
            && self.target.invite_id.as_ref() != Some(invite_id)
        {
            return Err(WireError::Protocol(
                "invite_accept intent does not bind the target invite".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRealmJoinPrepareResponseBody {
    pub request_id: RequestId,
    pub authority_bundle: RealmAuthorityBundle,
}

impl SelfRealmJoinPrepareResponseBody {
    pub fn validate_for_request(&self, request: &SelfRealmJoinPrepareRequestBody) -> Result<()> {
        request.validate()?;
        self.authority_bundle.validate_shape()?;
        let realm_stream = StreamRef::Realm {
            realm_id: request.target.realm_id.clone(),
        };
        if self.request_id != request.request_id
            || self.authority_bundle.realm_id != request.target.realm_id
            || self
                .authority_bundle
                .current_assertion
                .realm_stream_head
                .stream_ref
                != realm_stream
        {
            return Err(WireError::Protocol(
                "Realm join preparation does not bind the request and authority bundle".to_owned(),
            ));
        }
        Ok(())
    }
}

impl PeerRealmJoinBootstrapRequestBody {
    pub fn validate_selectors(&self) -> Result<()> {
        match (&self.cursor, &self.snapshot_id, self.governance_generation) {
            (None, None, None) => (),
            (Some(cursor), Some(_), Some(_))
                if self.content_intent.is_none()
                    && cursor.strip_prefix("ak:cursor:").is_some_and(|s| {
                        (1..=5462).contains(&s.len())
                            && s.bytes()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                    }) =>
            {
                ()
            }
            _ => {
                return Err(WireError::Protocol(
                    "incomplete or mixed bootstrap continuation".into(),
                ));
            }
        }
        if let Some(stream) = &self.history_stream_ref
            && (stream.realm_id() != Some(&self.realm_id)
                || !matches!(stream, StreamRef::Realm { .. }))
        {
            return Err(WireError::Protocol(
                "invalid project history selector".into(),
            ));
        }
        if let Some(intent) = &self.content_intent
            && (self.history_stream_ref.is_some()
                || !matches!(intent.effective_scope, arkret_wire::ScopeRef::Realm { .. })
                || intent.effective_scope.realm_id() != Some(&self.realm_id)
                || self.member_account_id.station_id != intent.controller_account_id.station_id
                || self.member_account_id == intent.controller_account_id)
        {
            return Err(WireError::Protocol(
                "invalid owned Agent project authority binding".into(),
            ));
        }
        Ok(())
    }

    /// Bind the complete history original to the fresh request. Signature,
    /// serving tenure and current disclosure are checked by the receiving Station.
    pub fn validate_history_snapshot(&self, snapshot: &RealmStateSnapshot) -> Result<()> {
        snapshot.validate_purpose()?;
        let Some(basis) = &snapshot.history_basis else {
            return Err(WireError::Protocol(
                "expected a stream history snapshot".into(),
            ));
        };
        if self.content_intent.is_some()
            || &snapshot.realm_id != &self.realm_id
            || basis.account_id != self.member_account_id
            || Some(&basis.stream_ref) != self.history_stream_ref.as_ref()
        {
            return Err(WireError::Protocol(
                "history snapshot differs from requested coverage".into(),
            ));
        }
        self.validate_selectors()?;
        let actor = arkret_wire::ActorId::account(self.member_account_id.clone());
        if snapshot
            .active_realm_member_revision(&actor)
            .is_none_or(|r| r.commit_id != self.membership_commit_id)
        {
            return Err(WireError::Protocol(
                "history does not cover the requested project membership generation".into(),
            ));
        }
        Ok(())
    }
}

/// Local assembled result. Persist all pages. Peer transport uses PeerBootstrapFirst
/// followed by PeerBootstrapPage, never this storage representation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRealmJoinBootstrapResponseBody {
    pub request_id: RequestId,
    pub authority_bundle: RealmAuthorityBundle,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_signer_fact: Option<crate::authority_commit::HistoricalProducerSignerFact>,
    #[serde(with = "arkret_wire::stored_snapshot")]
    pub snapshot: RealmStateSnapshot,
}

impl PeerRealmJoinBootstrapResponseBody {
    /// Check the original fact's byte-local binding. Authority and producer
    /// signatures remain the consuming Station's independent responsibility.
    pub fn validate_genesis_producer_fact(&self) -> Result<()> {
        let original = arkret_wire::CommittedEventFullView {
            event: self.authority_bundle.genesis_event.clone(),
            commit: self.authority_bundle.genesis_commit.clone(),
        };
        match (
            &original.commit.producer_signer_fact_digest,
            self.producer_signer_fact.as_ref(),
        ) {
            (Some(_), Some(fact)) => fact.validate_commit_binding(
                &original,
                original.event.event_id.digest_suite_code().digest_suite(),
            ),
            (None, None) => Ok(()),
            _ => Err(WireError::Protocol(
                "bootstrap Genesis requires exactly its original committed producer fact".into(),
            )),
        }
    }

    pub fn genesis_original(&self) -> Result<arkret_wire::CommittedEventFullView> {
        self.validate_genesis_producer_fact()?;
        let original = arkret_wire::CommittedEventFullView {
            event: self.authority_bundle.genesis_event.clone(),
            commit: self.authority_bundle.genesis_commit.clone(),
        };
        validate_bootstrap_genesis_original(&original, self.producer_signer_fact.as_ref())?;
        Ok(original)
    }
}

/// The exact collaboration founding original retained beside a bootstrap
/// anchor, without installing any pre-join ordinary replay prefix.
pub fn validate_bootstrap_genesis_original(
    original: &arkret_wire::CommittedEventFullView,
    fact: Option<&crate::authority_commit::HistoricalProducerSignerFact>,
) -> Result<()> {
    original.validate_shape()?;
    original.commit.validate_content_address()?;
    let event = &original.event;
    let suite = event.event_id.digest_suite_code().digest_suite();
    event.verify_event_id_matches_content_with_digest_suite(suite)?;
    event.verify_producer_proof_self_consistency(suite)?;
    if event.event_id != event.require_realm_id()?.event_id()
        || event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || original.commit.stream_position != 0
        || original.commit.previous_commit_ref.is_some()
        || original.commit.governance_generation != 0
        || !matches!(
            arkret_wire::GenesisGovernance::from_genesis(event)?,
            arkret_wire::GenesisGovernance::Collaboration
                | arkret_wire::GenesisGovernance::DirectConversation(_)
        )
    {
        return Err(WireError::Protocol(
            "bootstrap original is not the exact collaboration Realm Genesis".into(),
        ));
    }
    match (&original.commit.producer_signer_fact_digest, fact) {
        (Some(_), Some(fact)) => fact.validate_commit_binding(original, suite),
        (None, None) => Ok(()),
        _ => Err(WireError::Protocol(
            "bootstrap Genesis differs from its original producer fact".into(),
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnedAgentContentAction {
    #[serde(rename = "ak.call.join")]
    CallJoin,
    #[serde(rename = "ak.call.record")]
    CallRecord,
    #[serde(rename = "ak.call.screen_share")]
    CallScreenShare,
    #[serde(rename = "ak.call.signal.send")]
    CallSignalSend,
    #[serde(rename = "ak.call.transcribe")]
    CallTranscribe,
    #[serde(rename = "ak.event.read")]
    EventRead,
    #[serde(rename = "ak.message.create")]
    MessageCreate,
    #[serde(rename = "ak.message.redact.own")]
    MessageRedactOwn,
    #[serde(rename = "ak.message.revise.own")]
    MessageReviseOwn,
    #[serde(rename = "ak.object.read")]
    ObjectRead,
    #[serde(rename = "ak.object.read_content")]
    ObjectReadContent,
    #[serde(rename = "ak.object.read_history")]
    ObjectReadHistory,
    #[serde(rename = "ak.object.read_metadata")]
    ObjectReadMetadata,
    #[serde(rename = "ak.reaction.add")]
    ReactionAdd,
    #[serde(rename = "ak.reaction.remove")]
    ReactionRemove,
    #[serde(rename = "ak.strand.read")]
    StrandRead,
}

/// The content branch carries only the live answer to this specific intent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedAgentContentResponseBody {
    pub request_id: RequestId,
    pub content_intent: OwnedAgentContentIntent,
    pub membership_commit_id: StreamCommitId,
    pub scope_details: arkret_models_identity::SessionGrantScope,
}

impl OwnedAgentContentResponseBody {
    pub fn validate_binding(&self, request: &PeerRealmJoinBootstrapRequestBody) -> Result<()> {
        request.validate_selectors()?;
        if self.request_id != request.request_id
            || self.membership_commit_id != request.membership_commit_id
            || request.content_intent.as_ref() != Some(&self.content_intent)
            || self.scope_details.agent_key_authorization_ref
                != self.content_intent.agent_key_authorization_ref
            || self.scope_details.controller_principal_id
                != self.content_intent.controller_account_id.principal_id
        {
            return Err(WireError::Protocol(
                "content scope reply differs from its signed request".into(),
            ));
        }
        Ok(())
    }
}

/// First member response carries evidence once. Page-only replies cannot create authority.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerBootstrapFirst {
    pub request_id: RequestId,
    pub authority_bundle: RealmAuthorityBundle,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_signer_fact: Option<crate::authority_commit::HistoricalProducerSignerFact>,
    pub snapshot: arkret_wire::SnapshotFirst,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerBootstrapPage {
    pub request_id: RequestId,
    pub snapshot_page: arkret_wire::SnapshotPage,
}

/// All registered forms of the authenticated peer bootstrap response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PeerRealmJoinBootstrapOutcome {
    Snapshot(Box<PeerBootstrapFirst>),
    Page(Box<PeerBootstrapPage>),
    Content(Box<OwnedAgentContentResponseBody>),
}

include!("generated/realm_join_intake_contracts.rs");
