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
    AccountId, EndpointAuthBundleEntry, EndpointBundleRef, HistoryAccess, InviteId, JoinRule,
    RealmAuthorityBundle, RealmId, RealmStateSnapshot, RequestId, Result, StreamCommitId,
    StreamRef, WireError,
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
    pub mls_activated: bool,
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
        || &authority_bundle.current_assertion.realm_id != realm_id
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub intent: Option<RealmJoinIntent>,
}

impl PeerRealmJoinPreviewRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.requester_account_id.validate()?;
        if let Some(intent) = &self.intent {
            intent.validate_source(self.invite_id.as_ref(), self.realm_invite_link_id.as_ref())?;
        }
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub link_proof: Option<RealmInviteLinkProof>,
}

impl RealmJoinIntent {
    fn validate_source(
        &self,
        invite: Option<&InviteId>,
        link: Option<&arkret_wire::RealmInviteLinkId>,
    ) -> Result<()> {
        let valid = match self {
            Self::InviteAccept { invite_id } => invite == Some(invite_id) && link.is_none(),
            Self::InviteLinkAccept {
                realm_invite_link_id,
            } => link == Some(realm_invite_link_id) && invite.is_none(),
            Self::MemberJoin => invite.is_none() && link.is_none(),
            Self::Knock => invite.is_none() || link.is_none(),
        };
        if !valid {
            return Err(WireError::Protocol(
                "join intent does not bind its exact source".into(),
            ));
        }
        Ok(())
    }
}

impl SelfRealmJoinPrepareRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.target.validate()?;
        if self.target.realm_invite_link_id.is_some() != self.link_proof.is_some() {
            return Err(WireError::Protocol(
                "link prepare requires its exact possession proof".into(),
            ));
        }
        self.intent.validate_source(
            self.target.invite_id.as_ref(),
            self.target.realm_invite_link_id.as_ref(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRealmJoinPrepareResponseBody {
    pub request_id: RequestId,
    pub authority_bundle: RealmAuthorityBundle,
    pub mls_activated: bool,
}

impl SelfRealmJoinPrepareResponseBody {
    pub fn validate_for_request(&self, request: &SelfRealmJoinPrepareRequestBody) -> Result<()> {
        request.validate()?;
        self.authority_bundle.validate_shape()?;
        let realm_stream = StreamRef::Realm {
            realm_id: request.target.realm_id.clone(),
        };
        if self.request_id != request.request_id
            || self.authority_bundle.current_assertion.realm_id != request.target.realm_id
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

fn validate_bootstrap_bundle_refs(refs: &[EndpointBundleRef]) -> Result<()> {
    if refs.len() > 64
        || refs
            .windows(2)
            .any(|pair| pair[0].as_str() >= pair[1].as_str())
    {
        return Err(WireError::Protocol(
            "bootstrap endpoint cache hints must be strictly ordered and bounded".into(),
        ));
    }
    Ok(())
}

fn deserialize_bootstrap_bundle_refs<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<EndpointBundleRef>, D::Error> {
    let refs = Vec::<EndpointBundleRef>::deserialize(d)?;
    if refs.is_empty() {
        return Err(serde::de::Error::custom(
            "omit empty bootstrap endpoint hints",
        ));
    }
    validate_bootstrap_bundle_refs(&refs).map_err(serde::de::Error::custom)?;
    Ok(refs)
}

fn deserialize_genesis_bundles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<EndpointAuthBundleEntry>, D::Error> {
    let entries = arkret_wire::deserialize_endpoint_auth_bundles(d)?;
    if entries.len() != 1 {
        return Err(serde::de::Error::custom(
            "bootstrap requires a single Genesis bundle",
        ));
    }
    Ok(entries)
}

fn genesis_endpoint_evidence<'a>(
    reference: Option<&EndpointBundleRef>,
    known: &[EndpointBundleRef],
    entries: &'a [EndpointAuthBundleEntry],
) -> Result<Option<&'a EndpointAuthBundleEntry>> {
    validate_bootstrap_bundle_refs(known)?;
    match (reference.filter(|id| !known.contains(id)), entries) {
        (None, []) => Ok(None),
        (Some(id), [entry]) if &entry.endpoint_bundle_ref == id => {
            entry.validate_content_address()?;
            Ok(Some(entry))
        }
        _ => Err(WireError::Protocol(
            "bootstrap must deliver exactly the uncached Genesis endpoint original".into(),
        )),
    }
}

impl PeerRealmJoinBootstrapRequestBody {
    pub fn validate_selectors(&self) -> Result<()> {
        validate_bootstrap_bundle_refs(&self.known_endpoint_bundle_refs)?;
        if !self.known_endpoint_bundle_refs.is_empty()
            && (self.content_intent.is_some() || self.cursor.is_some())
        {
            return Err(WireError::Protocol(
                "endpoint cache hints are only valid on the initial membership request".into(),
            ));
        }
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
        if let Some(intent) = &self.content_intent
            && (!matches!(intent.effective_scope, arkret_wire::ScopeRef::Realm { .. })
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
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_genesis_bundles"
    )]
    pub endpoint_auth_bundles: Vec<EndpointAuthBundleEntry>,
    #[serde(with = "arkret_wire::stored_snapshot")]
    pub snapshot: RealmStateSnapshot,
}

impl PeerRealmJoinBootstrapResponseBody {
    /// Check delivery against the first request. A cache hit still requires
    /// the recipient to load and independently verify its retained original.
    pub fn validate_genesis_endpoint_evidence(
        &self,
        known: &[EndpointBundleRef],
    ) -> Result<Option<&EndpointAuthBundleEntry>> {
        self.validate_genesis_producer_fact()?;
        genesis_endpoint_evidence(
            self.producer_signer_fact
                .as_ref()
                .and_then(|fact| fact.user_bundle_ref()),
            known,
            &self.endpoint_auth_bundles,
        )
    }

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
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_genesis_bundles"
    )]
    pub endpoint_auth_bundles: Vec<EndpointAuthBundleEntry>,
    pub snapshot: arkret_wire::SnapshotFirst,
}

impl PeerBootstrapFirst {
    /// Validate exact evidence and the complete first-page byte budget
    /// before the recipient requests any continuation.
    pub fn validate_genesis_endpoint_evidence(
        &self,
        known: &[EndpointBundleRef],
    ) -> Result<Option<&EndpointAuthBundleEntry>> {
        if arkret_canonical::canonical_json_bytes(self)?.len() > 8_388_608 {
            return Err(WireError::Protocol(
                "bootstrap first page exceeds 8 MiB".into(),
            ));
        }
        let original = arkret_wire::CommittedEventFullView {
            event: self.authority_bundle.genesis_event.clone(),
            commit: self.authority_bundle.genesis_commit.clone(),
        };
        validate_bootstrap_genesis_original(&original, self.producer_signer_fact.as_ref())?;
        genesis_endpoint_evidence(
            self.producer_signer_fact
                .as_ref()
                .and_then(|fact| fact.user_bundle_ref()),
            known,
            &self.endpoint_auth_bundles,
        )
    }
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

#[cfg(test)]
mod bootstrap_endpoint_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hints_are_ordered_bounded_and_limited_to_first_request() {
        let realm = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [1; 32],
        ));
        let mut request = json!({
            "request_id": "ak:request:01964137-0000-7000-8000-000000000001",
            "realm_id": realm,
            "member_account_id": {
                "principal_id": "ak:did_core:webvh:QmbEooXNZnUGoXf1Y5PGT52Jx9urEv8e1CRZXDzSwyZBEo",
                "station_id": "ak:did_core:webvh:QmPM6m7U5jmyDZFyhKjBiaaxWYWuoG9Lxs8KkDeBzRSfVR"
            },
            "membership_commit_id": StreamCommitId::from_digest([1;32])
        });
        let bare: PeerRealmJoinBootstrapRequestBody =
            serde_json::from_value(request.clone()).unwrap();
        assert_eq!(serde_json::to_value(bare).unwrap(), request);
        let mut refs: Vec<_> = (0..65)
            .map(|i| EndpointBundleRef::from_digest([i; 32]))
            .collect();
        refs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        for invalid in [
            json!(null),
            json!([]),
            json!([refs[0], refs[0]]),
            json!([refs[1], refs[0]]),
            json!(refs),
        ] {
            request["known_endpoint_bundle_refs"] = invalid;
            assert!(
                serde_json::from_value::<PeerRealmJoinBootstrapRequestBody>(request.clone())
                    .is_err()
            );
        }
        request["known_endpoint_bundle_refs"] = json!(&refs[..64]);
        let mut first: PeerRealmJoinBootstrapRequestBody = serde_json::from_value(request).unwrap();
        first.validate_selectors().unwrap();
        first.cursor = Some("ak:cursor:next".into());
        first.snapshot_id = Some(arkret_wire::RealmSnapshotId::from_digest([1; 32]));
        first.governance_generation = Some(1);
        assert!(first.validate_selectors().is_err());
        first.known_endpoint_bundle_refs.clear();
        first.validate_selectors().unwrap();
    }

    #[test]
    fn only_uncached_user_genesis_requires_exact_content_addressed_original() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/agent-authority-evidence-fixture.json",
        )
        .unwrap();
        let entry: EndpointAuthBundleEntry =
            serde_json::from_value(fixture["controller_original"]["endpoint"].clone()).unwrap();
        let id = &entry.endpoint_bundle_ref;
        let entries = std::slice::from_ref(&entry);
        let cached = std::slice::from_ref(id);
        assert_eq!(
            genesis_endpoint_evidence(Some(id), &[], entries).unwrap(),
            Some(&entry)
        );
        assert!(genesis_endpoint_evidence(Some(id), &[], &[]).is_err());
        assert!(genesis_endpoint_evidence(Some(id), cached, entries).is_err());
        assert_eq!(
            genesis_endpoint_evidence(Some(id), cached, &[]).unwrap(),
            None
        );
        assert!(genesis_endpoint_evidence(None, &[], entries).is_err());
        assert_eq!(genesis_endpoint_evidence(None, &[], &[]).unwrap(), None);
        let wrong = EndpointBundleRef::from_digest([2; 32]);
        assert!(genesis_endpoint_evidence(Some(&wrong), &[], entries).is_err());
        let mut tampered = entry;
        tampered.endpoint_bundle_ref = wrong.clone();
        assert!(genesis_endpoint_evidence(Some(&wrong), &[], &[tampered]).is_err());
    }
}
