//! Closed exact-current Relation, moderation, Agent mode and issuer grant reads.
//!
//! The operation-specific selectors reuse the shared wire conflict-domain
//! identity, remain field-for-field equivalent to the closed selectors, and
//! never fall back to `serde_json::Value`.

use std::sync::OnceLock;

use arkret_models_collaboration::agent_interaction::{
    AgentInteractionExactCurrentSelector, CurrentAgentInteraction,
};
use arkret_models_collaboration::objects::relation::{Relation, RelationPrimaryConflictDomain};
use arkret_models_kernel::events_payloads::moderation::{
    ModerationDecisionLiftPayload, ModerationDecisionPayload, ModerationReviewResolution,
    ModerationReviewResolvePayload,
};
pub use arkret_models_kernel::exact_current_state::CanonicalEventDot;
use arkret_wire::{
    AccountId, CommitStreamHead, CurrentRevision, CurrentSelector, CurrentState, EventId, GrantId,
    RealmId, Result, StreamRef, WireError,
};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A formal `object_ref` restricted by the exact schema pattern at decode time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactModerationTargetRef(String);

impl ExactModerationTargetRef {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        static OBJECT_REF: OnceLock<Regex> = OnceLock::new();
        let pattern = OBJECT_REF.get_or_init(|| {
            Regex::new(concat!(
                r"^((?:ak:realm:[A-Za-z0-9_-]{44}|",
                r"ak:(space|actor_profile|strand|message|relation|event|grant|invite|realm_invite_link|call|report):[A-Za-z0-9_-]{44}|",
                r"ak:(policy|blob):[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})|",
                r"ak:blob:(sha256|blake3):[0-9a-f]{64}|did:[^\s]+|(sha256|blake3):[0-9a-f]{64})$"
            ))
            .expect("formal object_ref regex is valid")
        });
        if !pattern.is_match(&value) {
            return Err(WireError::Protocol(
                "exact-current moderation target_ref is not a formal object_ref".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for ExactModerationTargetRef {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ExactModerationTargetRef {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationExactCurrentSelectorKind {
    Relation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelationExactCurrentSelector {
    pub kind: RelationExactCurrentSelectorKind,
    pub primary_conflict_domain: RelationPrimaryConflictDomain,
}

impl RelationExactCurrentSelector {
    pub fn new(primary_conflict_domain: RelationPrimaryConflictDomain) -> Result<Self> {
        primary_conflict_domain.validate()?;
        Ok(Self {
            kind: RelationExactCurrentSelectorKind::Relation,
            primary_conflict_domain,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationStateExactCurrentSelectorKind {
    ModerationState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationStateExactCurrentSelector {
    pub kind: ModerationStateExactCurrentSelectorKind,
    pub target_ref: ExactModerationTargetRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberJoinOriginSelectorKind {
    MemberJoinOrigin,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberJoinOriginSelector {
    pub kind: MemberJoinOriginSelectorKind,
    pub actor_id: arkret_wire::ActorId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberCleanupBasisSelectorKind {
    MemberCleanupBasis,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberCleanupBasisSelector {
    pub kind: MemberCleanupBasisSelectorKind,
    pub actor_id: arkret_wire::ActorId,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberJoinMethod {
    Creator,
    DirectInvite,
    InviteLink,
    KnockAdmitted,
    ControllerAdded,
    SelfJoin,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberJoinOriginValue {
    pub method: MemberJoinMethod,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub joined_at: arkret_canonical::Timestamp,
    pub preceded_by_knock: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum MemberJoinAttribution {
    Inviter {
        inviter_account_id: AccountId,
    },
    LinkCreator {
        link_creator_account_id: AccountId,
    },
    AdmittedBy {
        admitted_by_actor_id: arkret_wire::ActorId,
    },
    Controller {
        controller_actor_id: arkret_wire::ActorId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentMemberJoinOrigin {
    pub selector: MemberJoinOriginSelector,
    pub revision: CurrentRevision,
    pub value: MemberJoinOriginValue,
}
impl MemberJoinOriginValue {
    fn validate_attribution(&self, attribution: Option<&MemberJoinAttribution>) -> Result<()> {
        use MemberJoinAttribution as A;
        use MemberJoinMethod as M;
        let valid = match self.method {
            M::Creator | M::SelfJoin => attribution.is_none() && !self.preceded_by_knock,
            M::DirectInvite => matches!(attribution, None | Some(A::Inviter { .. })),
            M::InviteLink => matches!(attribution, None | Some(A::LinkCreator { .. })),
            M::KnockAdmitted => {
                self.preceded_by_knock && matches!(attribution, None | Some(A::AdmittedBy { .. }))
            }
            M::ControllerAdded => {
                !self.preceded_by_knock && matches!(attribution, None | Some(A::Controller { .. }))
            }
        };
        if !valid {
            return Err(WireError::Protocol(
                "join attribution differs from the admission method".into(),
            ));
        }
        match attribution {
            Some(A::Inviter { inviter_account_id }) => inviter_account_id.validate(),
            Some(A::LinkCreator {
                link_creator_account_id,
            }) => link_creator_account_id.validate(),
            Some(A::AdmittedBy {
                admitted_by_actor_id,
            }) => admitted_by_actor_id.validate(),
            Some(A::Controller {
                controller_actor_id,
            }) => controller_actor_id.validate(),
            None => Ok(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExactCurrentStateSelector {
    MemberJoinOrigin(MemberJoinOriginSelector),
    MemberCleanupBasis(MemberCleanupBasisSelector),
    Sidecar(SidecarExactSelector),
    Relation(RelationExactCurrentSelector),
    StrandWatch(arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentSelector),
    ModerationState(ModerationStateExactCurrentSelector),
    AgentInteraction(AgentInteractionExactCurrentSelector),
    CapabilityGrant(CapabilityGrantExactCurrentSelector),
    AppletRegistration(AppletRegistrationExactCurrentSelector),
    Policy(PolicyExactCurrentSelector),
    CalendarScheduleSource(CalendarScheduleSourceExactSelector),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarScheduleSourceExactSelectorKind {
    CalendarScheduleSource,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarScheduleSourceExactSelector {
    pub kind: CalendarScheduleSourceExactSelectorKind,
    pub strand_id: arkret_wire::StrandId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SidecarExactSelector {
    Sidecar {},
    SidecarContext {
        source_context_ref: arkret_wire::SidecarContextRef,
    },
    SidecarExchangeControls {
        strand_id: arkret_wire::StrandId,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SidecarExactValue {
    Sidecar(arkret_models_collaboration::sidecar::Sidecar),
    Context(arkret_models_collaboration::events_payloads::SidecarContextAttachPayload),
    ExchangeControls(arkret_models_collaboration::sidecar::SidecarExchangeControlsValue),
}

#[derive(Clone, Debug)]
pub struct SidecarExactCurrentState {
    pub realm_id: RealmId,
    pub selector: SidecarExactSelector,
    pub revision: CurrentRevision,
    pub value: SidecarExactValue,
}
impl SidecarExactCurrentState {
    fn matches(&self, requested: &SidecarExactSelector) -> bool {
        match (&self.selector, &self.value, requested) {
            (
                SidecarExactSelector::Sidecar {},
                SidecarExactValue::Sidecar(value),
                SidecarExactSelector::Sidecar {},
            ) => value.validate_shape().is_ok(),
            (
                SidecarExactSelector::SidecarContext {
                    source_context_ref, ..
                },
                SidecarExactValue::Context(value),
                SidecarExactSelector::SidecarContext {
                    source_context_ref: expected,
                },
            ) => source_context_ref == expected && &value.source_context_ref == expected,
            (
                SidecarExactSelector::SidecarExchangeControls { strand_id, .. },
                SidecarExactValue::ExchangeControls(value),
                SidecarExactSelector::SidecarExchangeControls {
                    strand_id: expected,
                },
            ) => strand_id == expected && value.validate_for_strand(expected).is_ok(),
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentCalendarScheduleSource {
    pub selector: CalendarScheduleSourceExactSelector,
    pub revision: CurrentRevision,
    pub value: arkret_wire::CalendarScheduleSourceValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityGrantExactCurrentSelectorKind {
    CapabilityGrant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrantExactCurrentSelector {
    pub kind: CapabilityGrantExactCurrentSelectorKind,
    pub grant_id: GrantId,
}

#[derive(Clone, Debug)]
pub struct CurrentCapabilityGrant {
    pub selector: CapabilityGrantExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: arkret_models_kernel::governance::grant_constraint::CapabilityGrant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRegistrationExactCurrentSelectorKind {
    AppletRegistration,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRegistrationExactCurrentSelector {
    pub kind: AppletRegistrationExactCurrentSelectorKind,
    pub applet_id: arkret_wire::AppletId,
    pub service_id: arkret_wire::DidCoreId,
}

/// Exact accepted Applet registration with its shared typed payload.
#[derive(Clone, Debug)]
pub struct CurrentAppletRegistration {
    pub selector: AppletRegistrationExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: Box<crate::applet::AppletRegistrationPayload>,
}

// Exact typed results share the same selector-bound projection as snapshot
// rows. Only the typed, restored domain value reaches the caller.
fn serialize_projected_row<S: Serializer>(
    selector: CurrentSelector,
    revision: &CurrentRevision,
    value: &impl Serialize,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let value = serde_json::to_value(value).map_err(serde::ser::Error::custom)?;
    let value = selector
        .compact_value_from_selector(&value)
        .map_err(serde::ser::Error::custom)?;
    CurrentState::Value {
        selector,
        revision: revision.clone(),
        value,
    }
    .serialize(serializer)
}

impl Serialize for CurrentCapabilityGrant {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serialize_projected_row(
            CurrentSelector::CapabilityGrant {
                grant_id: self.selector.grant_id.clone(),
            },
            &self.revision,
            &self.value,
            serializer,
        )
    }
}
impl<'de> Deserialize<'de> for CurrentCapabilityGrant {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let CurrentState::Value {
            selector,
            revision,
            value,
        } = CurrentState::deserialize(deserializer)?;
        let CurrentSelector::CapabilityGrant { grant_id } = &selector else {
            return Err(serde::de::Error::custom(
                "capability grant selector required",
            ));
        };
        let value = selector
            .materialize_value_from_selector(&value)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            selector: CapabilityGrantExactCurrentSelector {
                kind: CapabilityGrantExactCurrentSelectorKind::CapabilityGrant,
                grant_id: grant_id.clone(),
            },
            revision,
            value: serde_json::from_value(value).map_err(serde::de::Error::custom)?,
        })
    }
}

impl Serialize for CurrentAppletRegistration {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serialize_projected_row(
            CurrentSelector::AppletRegistration {
                applet_id: self.selector.applet_id.clone(),
                service_id: self.selector.service_id.clone(),
            },
            &self.revision,
            &self.value,
            serializer,
        )
    }
}
impl<'de> Deserialize<'de> for CurrentAppletRegistration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let CurrentState::Value {
            selector,
            revision,
            value,
        } = CurrentState::deserialize(deserializer)?;
        let CurrentSelector::AppletRegistration {
            applet_id,
            service_id,
        } = &selector
        else {
            return Err(serde::de::Error::custom(
                "Applet registration selector required",
            ));
        };
        let value = selector
            .materialize_value_from_selector(&value)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            selector: AppletRegistrationExactCurrentSelector {
                kind: AppletRegistrationExactCurrentSelectorKind::AppletRegistration,
                applet_id: applet_id.clone(),
                service_id: service_id.clone(),
            },
            revision,
            value: serde_json::from_value(value).map_err(serde::de::Error::custom)?,
        })
    }
}

impl Serialize for SidecarExactCurrentState {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let realm_id = self.realm_id.clone();
        let selector = match &self.selector {
            SidecarExactSelector::Sidecar {} => CurrentSelector::Sidecar { realm_id },
            SidecarExactSelector::SidecarContext { source_context_ref } => {
                CurrentSelector::SidecarContext {
                    realm_id,
                    source_context_ref: source_context_ref.clone(),
                }
            }
            SidecarExactSelector::SidecarExchangeControls { strand_id } => {
                CurrentSelector::SidecarExchangeControls {
                    realm_id,
                    strand_id: strand_id.clone(),
                }
            }
        };
        if !self.matches(&self.selector) {
            return Err(serde::ser::Error::custom(
                "Sidecar selector and current value differ",
            ));
        }
        serialize_projected_row(selector, &self.revision, &self.value, serializer)
    }
}
impl<'de> Deserialize<'de> for SidecarExactCurrentState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let CurrentState::Value {
            selector,
            revision,
            value,
        } = CurrentState::deserialize(deserializer)?;
        let value = selector
            .materialize_value_from_selector(&value)
            .map_err(serde::de::Error::custom)?;
        let (realm_id, selector, value) = match selector {
            CurrentSelector::Sidecar { realm_id } => (
                realm_id,
                SidecarExactSelector::Sidecar {},
                SidecarExactValue::Sidecar(
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?,
                ),
            ),
            CurrentSelector::SidecarContext {
                realm_id,
                source_context_ref,
            } => (
                realm_id,
                SidecarExactSelector::SidecarContext { source_context_ref },
                SidecarExactValue::Context(
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?,
                ),
            ),
            CurrentSelector::SidecarExchangeControls {
                realm_id,
                strand_id,
            } => (
                realm_id,
                SidecarExactSelector::SidecarExchangeControls { strand_id },
                SidecarExactValue::ExchangeControls(
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?,
                ),
            ),
            _ => return Err(serde::de::Error::custom("Sidecar selector required")),
        };
        Ok(Self {
            realm_id,
            selector,
            revision,
            value,
        })
    }
}

impl ExactCurrentStateSelector {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Relation(selector) => selector.primary_conflict_domain.validate(),
            Self::StrandWatch(selector) => selector
                .watcher_actor_id
                .as_account_id()
                .ok_or_else(|| WireError::Protocol("strand watch requires an account".into()))?
                .validate(),
            Self::MemberJoinOrigin(row) => row.actor_id.validate(),
            Self::MemberCleanupBasis(row) => row
                .actor_id
                .as_account_id()
                .ok_or_else(|| WireError::Protocol("cleanup selector requires an Account".into()))?
                .validate(),
            Self::Sidecar(_)
            | Self::ModerationState(_)
            | Self::AgentInteraction(_)
            | Self::Policy(_)
            | Self::AppletRegistration(_)
            | Self::CapabilityGrant(_)
            | Self::CalendarScheduleSource(_) => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyExactCurrentSelectorKind {
    Policy,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyExactCurrentSelector {
    pub kind: PolicyExactCurrentSelectorKind,
    pub policy_id: arkret_wire::PolicyId,
}
mod policy_projection;

/// Domain form reconstructed from the selector and the projected policy body.
#[derive(Clone, Debug)]
pub struct CurrentPolicy {
    pub selector: PolicyExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: arkret_models_kernel::governance::operation_wire::PolicySetValue,
}

/// `ak.self.current_state.read.exact.v1` request body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactCurrentStateReadRequestBody {
    pub stream_ref: StreamRef,
    pub selector: ExactCurrentStateSelector,
}

impl ExactCurrentStateReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        if matches!(self.selector, ExactCurrentStateSelector::Sidecar(_))
            && !matches!(self.stream_ref, StreamRef::Realm { .. })
        {
            return Err(WireError::Protocol(
                "exact-current Sidecar selector requires a Realm stream".into(),
            ));
        }
        self.selector.validate()
    }
}

/// Closed S2S request from the authenticated subject's hosting Station.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerExactCurrentStateReadRequestBody {
    pub realm_id: RealmId,
    pub requester_account_id: AccountId,
    pub selector: ExactCurrentStateSelector,
}

impl PeerExactCurrentStateReadRequestBody {
    pub fn validate(&self) -> Result<()> {
        if matches!(self.selector, ExactCurrentStateSelector::Sidecar(_)) {
            return Err(WireError::Protocol(
                "peer exact-current read forbids Sidecar selectors".into(),
            ));
        }
        if let ExactCurrentStateSelector::StrandWatch(selector) = &self.selector
            && selector.watcher_actor_id.as_account_id() != Some(&self.requester_account_id)
        {
            return Err(WireError::Protocol(
                "strand watch requester mismatch".into(),
            ));
        }
        self.requester_account_id.validate()?;
        self.self_request().validate()
    }

    pub fn self_request(&self) -> ExactCurrentStateReadRequestBody {
        ExactCurrentStateReadRequestBody {
            stream_ref: StreamRef::Realm {
                realm_id: self.realm_id.clone(),
            },
            selector: self.selector.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentRelation {
    pub selector: RelationExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: arkret_wire::relation::RelationStateValue,
}

impl CurrentRelation {
    pub fn relation(&self, realm: &RealmId) -> Result<Relation> {
        Relation::from_current_value(
            &serde_json::to_value(&self.value)?,
            realm,
            &self.selector.primary_conflict_domain,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ModerationAssertionValue {
    Decision(ModerationDecisionPayload),
    Lift(ModerationDecisionLiftPayload),
    Resolve(ModerationReviewResolvePayload),
}

impl ModerationAssertionValue {
    pub fn target_ref(&self) -> &str {
        match self {
            Self::Decision(value) => &value.target_ref,
            Self::Resolve(value) => &value.target_ref,
            Self::Lift(value) => &value.target_ref,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationDecisionEntry {
    pub tag_id: CanonicalEventDot,
    pub value: ModerationAssertionValue,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationStateValue {
    pub assertions: Vec<ModerationDecisionEntry>,
}

impl ModerationStateValue {
    /// Fold a complete accepted assertion set. Resolution references suppress
    /// review entries permanently, even when the replacement itself expires.
    pub fn active_decision_at(
        &self,
        id: &EventId,
        at: arkret_canonical::Timestamp,
    ) -> Option<&str> {
        let entry = self
            .assertions
            .iter()
            .find(|row| row.tag_id.event_id() == id)?;
        let (decision, target) = match &entry.value {
            ModerationAssertionValue::Decision(d)
                if d.effective_at.is_none_or(|t| t <= at)
                    && d.expires_at.is_none_or(|t| t > at) =>
            {
                if d.decision == "require_review" {
                    let resolved=self.assertions.iter().any(|row|matches!(&row.value,ModerationAssertionValue::Resolve(r) if r.target_ref==d.target_ref && r.request_canonical_digest==d.request_canonical_digest && r.decision_refs.contains(id)));
                    return (!resolved).then_some("require_review");
                }
                (d.decision.as_str(), &d.target_ref)
            }
            ModerationAssertionValue::Resolve(r) if r.expires_at.is_none_or(|t| t > at) => (
                match r.resolution {
                    ModerationReviewResolution::Allow => return None,
                    ModerationReviewResolution::Quarantine => "quarantine",
                    ModerationReviewResolution::HardDeny => "hard_deny",
                },
                &r.target_ref,
            ),
            _ => return None,
        };
        let lifted=self.assertions.iter().any(|row|matches!(&row.value,ModerationAssertionValue::Lift(l) if &l.decision_ref==id && &l.target_ref==target && l.effective_at.is_none_or(|t|t<=at)));
        (!lifted).then_some(decision)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentModerationState {
    pub selector: ModerationStateExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: ModerationStateValue,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExactCurrentState {
    MemberJoinOrigin(CurrentMemberJoinOrigin),
    Sidecar(SidecarExactCurrentState),
    Relation(CurrentRelation),
    StrandWatch(arkret_models_collaboration::strand_watch_operations::CurrentStrandWatch),
    ModerationState(CurrentModerationState),
    AgentInteraction(CurrentAgentInteraction),
    CapabilityGrant(CurrentCapabilityGrant),
    AppletRegistration(CurrentAppletRegistration),
    Policy(CurrentPolicy),
    CalendarScheduleSource(CurrentCalendarScheduleSource),
}

impl ExactCurrentState {
    /// Structural cut binding shared by exact reads and Applet material supply.
    /// This does not grant either read authority or authenticate the head.
    pub(crate) fn validate_covering_head(&self, head: &CommitStreamHead) -> Result<()> {
        let revision = self.revision();
        if revision.stream_position > head.stream_position
            || (revision.stream_position == head.stream_position
                && revision.commit_id != head.commit_id)
        {
            return Err(WireError::Protocol(
                "exact-current revision is not bounded by the effective stream head".into(),
            ));
        }
        Ok(())
    }

    fn revision(&self) -> &CurrentRevision {
        match self {
            Self::MemberJoinOrigin(entry) => &entry.revision,
            Self::Sidecar(entry) => &entry.revision,
            Self::Relation(entry) => &entry.revision,
            Self::StrandWatch(entry) => &entry.revision,
            Self::ModerationState(entry) => &entry.revision,
            Self::AgentInteraction(entry) => &entry.revision,
            Self::AppletRegistration(entry) => &entry.revision,
            Self::CapabilityGrant(entry) => &entry.revision,
            Self::Policy(entry) => &entry.revision,
            Self::CalendarScheduleSource(entry) => &entry.revision,
        }
    }

    fn matches_selector(&self, requested: &ExactCurrentStateSelector) -> bool {
        if let (
            Self::MemberJoinOrigin(entry),
            ExactCurrentStateSelector::MemberJoinOrigin(selector),
        ) = (self, requested)
        {
            return entry.selector == *selector;
        }
        if let (Self::Sidecar(entry), ExactCurrentStateSelector::Sidecar(selector)) =
            (self, requested)
        {
            return entry.matches(selector);
        }
        if let (
            Self::AppletRegistration(entry),
            ExactCurrentStateSelector::AppletRegistration(selector),
        ) = (self, requested)
        {
            return &entry.selector == selector;
        }
        if let (Self::Policy(entry), ExactCurrentStateSelector::Policy(selector)) =
            (self, requested)
        {
            return &entry.selector == selector;
        }
        if let (
            Self::CalendarScheduleSource(entry),
            ExactCurrentStateSelector::CalendarScheduleSource(selector),
        ) = (self, requested)
        {
            return &entry.selector == selector;
        }
        if let (
            Self::CapabilityGrant(entry),
            ExactCurrentStateSelector::CapabilityGrant(selector),
        ) = (self, requested)
        {
            return &entry.selector == selector;
        }
        if let (
            Self::AgentInteraction(entry),
            ExactCurrentStateSelector::AgentInteraction(selector),
        ) = (self, requested)
        {
            return &entry.selector == selector;
        }
        matches!(
            (self, requested),
            (Self::StrandWatch(entry),ExactCurrentStateSelector::StrandWatch(selector)) if &entry.selector==selector
        ) || matches!((self,requested),
            (Self::Relation(entry), ExactCurrentStateSelector::Relation(selector))
                if &entry.selector == selector
        ) || matches!(
            (self, requested),
            (
                Self::ModerationState(entry),
                ExactCurrentStateSelector::ModerationState(selector)
            ) if &entry.selector == selector
        )
    }

    fn validate_value(&self, realm_id: &RealmId) -> Result<()> {
        match self {
            Self::MemberJoinOrigin(_) | Self::StrandWatch(_) => Ok(()),
            Self::Sidecar(entry) => {
                if &entry.realm_id != realm_id
                    || matches!(&entry.value, SidecarExactValue::Sidecar(value) if &value.id != realm_id)
                {
                    return Err(WireError::Protocol(
                        "Sidecar exact-current entry differs from requested Realm".into(),
                    ));
                }
                Ok(())
            }
            Self::AppletRegistration(entry) => {
                if entry.value.applet_id != entry.selector.applet_id
                    || entry.value.service_id != entry.selector.service_id
                {
                    return Err(WireError::Protocol(
                        "Applet registration current binding mismatch".into(),
                    ));
                }
                Ok(())
            }
            Self::Policy(entry) => {
                entry.value.validate()?;
                if &entry.selector.policy_id != entry.value.policy_id() {
                    return Err(WireError::Protocol(
                        "exact Policy current binding mismatch".into(),
                    ));
                }
                match &entry.value {
                    arkret_models_kernel::governance::operation_wire::PolicySetValue::Governance(policy)
                        if matches!(
                            policy.policy_kind,
                            arkret_wire::PolicyKind::Agent | arkret_wire::PolicyKind::Applet
                        ) && policy.realm_id.as_ref() == Some(realm_id) =>
                    {
                        Ok(())
                    }
                    _ => Err(WireError::Protocol(
                        "exact Policy supply requires managed family".into(),
                    )),
                }
            }
            Self::CalendarScheduleSource(entry) => entry.value.validate_for_current(
                realm_id,
                &StreamRef::Realm {
                    realm_id: realm_id.clone(),
                },
                &entry.revision,
            ),
            Self::CapabilityGrant(entry) => {
                if entry.value.id != entry.selector.grant_id
                    || entry.value.realm_id.as_ref() != Some(realm_id)
                    || entry.value.owned_agent_issuer().is_none()
                {
                    return Err(WireError::Protocol(
                        "exact-current grant identity or Realm stream mismatch".into(),
                    ));
                }
                Ok(())
            }
            Self::AgentInteraction(_) => Ok(()),
            Self::Relation(entry) => entry.relation(realm_id).map(|_| ()),
            Self::ModerationState(entry) => {
                if entry
                    .value
                    .assertions
                    .windows(2)
                    .any(|pair| pair[0].tag_id >= pair[1].tag_id)
                {
                    return Err(WireError::Protocol(
                        "moderation assertions must be strictly sorted and unique by tag_id"
                            .to_owned(),
                    ));
                }
                for assertion in &entry.value.assertions {
                    if let ModerationAssertionValue::Resolve(value) = &assertion.value {
                        value.validate()?;
                    }
                }
                if entry.value.assertions.iter().any(|assertion| {
                    assertion.value.target_ref() != entry.selector.target_ref.as_str()
                }) {
                    return Err(WireError::Protocol(
                        "moderation assertion target_ref differs from its selector".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Closed absence selector; moderation has no never-written create opening.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NeverWrittenExactCurrentSelector {
    Sidecar(SidecarExactSelector),
    AppletRegistration(AppletRegistrationExactCurrentSelector),
    Policy(PolicyExactCurrentSelector),
    Relation(RelationExactCurrentSelector),
    StrandWatch(arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentSelector),
    AgentInteraction(AgentInteractionExactCurrentSelector),
}

/// Same-cut outcome, including explicit never-written Agent defaults.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum ExactCurrentStateReadResponseBody {
    MemberCleanupBasis {
        realm_id: RealmId,
        selector: MemberCleanupBasisSelector,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        join_commit_id: arkret_wire::StreamCommitId,
    },
    Present {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        attribution: Option<MemberJoinAttribution>,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        effective_stream_head: CommitStreamHead,
        current_state: ExactCurrentState,
    },
    NeverWritten {
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        effective_stream_head: CommitStreamHead,
        selector: NeverWrittenExactCurrentSelector,
    },
}

impl ExactCurrentStateReadResponseBody {
    /// Validate every caller-visible binding before the result can supply a CAS
    /// basis. The governing generation must come from the caller's separately
    /// verified current Station state.
    pub fn validate_for_request(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        expected_governance_generation: u64,
    ) -> Result<()> {
        request.validate()?;
        if let Self::MemberCleanupBasis {
            realm_id,
            selector,
            governance_generation,
            ..
        } = self
        {
            if !matches!(&request.selector,ExactCurrentStateSelector::MemberCleanupBasis(requested) if requested==selector)
                || request.stream_ref
                    != (StreamRef::Realm {
                        realm_id: realm_id.clone(),
                    })
                || expected_governance_generation != *governance_generation
            {
                return Err(WireError::Protocol(
                    "cleanup answer differs from requested membership cut".into(),
                ));
            }
            return Ok(());
        }
        let (generation, head) = match self {
            Self::MemberCleanupBasis { .. } => unreachable!(),
            Self::Present {
                governance_generation,
                effective_stream_head,
                ..
            }
            | Self::NeverWritten {
                governance_generation,
                effective_stream_head,
                ..
            } => (governance_generation, effective_stream_head),
        };
        if head.stream_ref != request.stream_ref {
            return Err(WireError::Protocol(
                "exact-current response stream differs from request".to_owned(),
            ));
        }
        if *generation != expected_governance_generation {
            return Err(WireError::Protocol(
                "exact-current response uses a stale governance generation".to_owned(),
            ));
        }
        match self {
            Self::MemberCleanupBasis { .. } => unreachable!(),
            Self::NeverWritten { selector, .. } => {
                if matches!(
                    selector,
                    NeverWrittenExactCurrentSelector::AppletRegistration(_)
                        | NeverWrittenExactCurrentSelector::AgentInteraction(_)
                        | NeverWrittenExactCurrentSelector::Policy(_)
                ) && !matches!(head.stream_ref, StreamRef::Realm { .. })
                {
                    return Err(WireError::Protocol(
                        "Agent interaction absence must use the Realm stream".into(),
                    ));
                }
                if !matches!((&request.selector, selector),(ExactCurrentStateSelector::Sidecar(a),NeverWrittenExactCurrentSelector::Sidecar(b)) if a==b)
                    && !matches!(
                        (&request.selector, selector),
                        (ExactCurrentStateSelector::Relation(requested), NeverWrittenExactCurrentSelector::Relation(actual)) if requested == actual
                    )
                    && !matches!((&request.selector,selector),(ExactCurrentStateSelector::StrandWatch(requested),NeverWrittenExactCurrentSelector::StrandWatch(actual)) if requested==actual)
                    && !matches!((&request.selector, selector), (ExactCurrentStateSelector::AgentInteraction(requested), NeverWrittenExactCurrentSelector::AgentInteraction(actual)) if requested == actual)
                    && !matches!((&request.selector,selector),(ExactCurrentStateSelector::AppletRegistration(requested),NeverWrittenExactCurrentSelector::AppletRegistration(actual)) if requested==actual)
                    && !matches!((&request.selector,selector),(ExactCurrentStateSelector::Policy(requested),NeverWrittenExactCurrentSelector::Policy(actual)) if requested==actual)
                {
                    return Err(WireError::Protocol(
                        "exact-current never_written selector differs from request".to_owned(),
                    ));
                }
            }
            Self::Present {
                current_state: entry,
                attribution,
                ..
            } => {
                match entry {
                    ExactCurrentState::MemberJoinOrigin(row) => {
                        row.value.validate_attribution(attribution.as_ref())?
                    }
                    _ if attribution.is_some() => {
                        return Err(WireError::Protocol(
                            "attribution requires member join origin".into(),
                        ));
                    }
                    _ => {}
                }
                if !entry.matches_selector(&request.selector) {
                    return Err(WireError::Protocol(
                        "exact-current present selector differs from request".to_owned(),
                    ));
                }
                // The revision position is only comparable on its own covering
                // stream; never bound a row by another stream's same position.
                entry.validate_covering_head(head)?;
                if let Some(realm_id) = request.stream_ref.realm_id() {
                    entry.validate_value(realm_id)?;
                }
            }
        }
        Ok(())
    }
}

/// Validate minimal Calendar sources against the same authenticated current cut.
pub fn validate_calendar_current_pairs(
    realm: &RealmId,
    entries: &[arkret_wire::CurrentState],
) -> Result<()> {
    use arkret_wire::{CurrentSelector as S, CurrentState as R};
    let reject = |message: &str| WireError::Protocol(message.into());
    for entry in entries {
        let R::Value {
            selector,
            revision,
            value,
        } = entry;
        match selector {
            S::CalendarScheduleSource { strand_id } => {
                if entries.iter().filter(|entry| matches!(entry, R::Value { selector: S::CalendarScheduleSource { strand_id: id }, .. } if id == strand_id)).count() != 1 {
                    return Err(reject("Calendar source selector is duplicated"));
                }
                let mut paired = entries.iter().filter_map(|entry| {
                    let R::Value { selector, revision, value } = entry;
                    matches!(selector, S::Strand { strand_id: id } if id == strand_id).then_some((revision, value))
                });
                let (basis, strand_value) = paired.next().ok_or_else(|| reject("Calendar source lacks its paired Strand"))?;
                if paired.next().is_some() || basis != revision {
                    return Err(reject("Calendar source and Strand do not share one exact cut"));
                }
                let source: arkret_wire::CalendarScheduleSourceValue = serde_json::from_value(value.clone())?;
                let stream = StreamRef::Realm { realm_id: realm.clone() };
                source.validate_for_current(realm, &stream, basis)?;
                let strand: arkret_models_collaboration::objects::strand::Strand = serde_json::from_value(strand_value.clone())?;
                let scope = arkret_wire::ScopeRef::realm(strand.realm_id.clone());
                if source.effective_scope != scope { return Err(reject("Calendar source scope differs from its Strand")); }
                match (&strand.encrypted_metadata, &source.metadata_context) {
                    (Some(envelope), Some(context)) if envelope.payload_digest()? == context.payload_digest => {},
                    (None, None) => {},
                    _ => return Err(reject("Calendar metadata context differs from current ciphertext")),
                }
            }
            S::Strand { strand_id } if (value.get("encrypted_metadata").is_some_and(|v| !v.is_null()) || value.pointer("/metadata/fields/calendar").is_some())
                && !entries.iter().any(|entry| matches!(entry, R::Value { selector: S::CalendarScheduleSource { strand_id: id }, .. } if id == strand_id)) => {
                    return Err(reject("Calendar Strand lacks a current source sibling"));
                }
            _ => {},
        }
    }
    Ok(())
}

#[cfg(test)]
mod calendar_current_pair_tests {
    use arkret_wire::{
        ActorId, CalendarScheduleSourceValue, CommittedEventRef, CurrentSelector, CurrentState,
        EventId, ScopeRef, StrandId,
    };
    use serde_json::json;

    use super::*;
    fn event(byte: u8) -> EventId {
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
    }
    fn rows() -> (RealmId, Vec<CurrentState>) {
        let realm = RealmId::from_event_id(&event(1));
        let id = StrandId::from_event_id(&event(2));
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let revision = CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::from_digest([5; 32]),
            stream_position: 5,
        };
        let mut strand = arkret_models_collaboration::objects::strand::Strand::discussion(
            id.clone(),
            realm.clone(),
            "calendar",
            ActorId::service(
                arkret_wire::DidCoreId::new("ak:did_core:web:calendar.example").unwrap(),
            ),
        );
        strand.metadata.as_mut().unwrap().fields.insert("calendar".into(), json!({"start":"2026-10-07","end":"2026-10-08","timezone":"UTC","tzdb_version":"2025b","all_day":true,"status":"confirmed"}));
        let source = CalendarScheduleSourceValue {
            effective_scope: ScopeRef::Realm {
                realm_id: realm.clone(),
            },
            source: Some(CommittedEventRef {
                event_id: event(3),
                commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
                stream_ref: stream,
                stream_position: 3,
            }),
            strand_revision: revision.clone(),
            metadata_context: None,
        };
        (
            realm,
            vec![
                CurrentState::Value {
                    selector: CurrentSelector::Strand {
                        strand_id: id.clone(),
                    },
                    revision: revision.clone(),
                    value: serde_json::to_value(strand).unwrap(),
                },
                CurrentState::Value {
                    selector: CurrentSelector::CalendarScheduleSource { strand_id: id },
                    revision,
                    value: serde_json::to_value(source).unwrap(),
                },
            ],
        )
    }
    #[test]
    fn calendar_source_reconstructs_below_floor_and_rejects_missing_or_mismatched_pair() {
        let (realm, rows) = rows();
        validate_calendar_current_pairs(&realm, &rows).unwrap();
        assert!(validate_calendar_current_pairs(&realm, &rows[..1]).is_err());
        assert!(validate_calendar_current_pairs(&realm, &rows[1..]).is_err());
        let mut bad = rows.clone();
        let CurrentState::Value { revision, .. } = &mut bad[1];
        revision.stream_position += 1;
        assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
        let mut bad = rows.clone();
        let CurrentState::Value { value, .. } = &mut bad[1];
        value["source"]["stream_position"] = json!(6);
        assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
        let mut bad = rows;
        let CurrentState::Value { value, .. } = &mut bad[1];
        value["effective_scope"]["realm_id"] = json!(RealmId::from_event_id(&event(9)));
        assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
    }
    #[test]
    fn encrypted_calendar_context_binds_ciphertext_kind_and_unique_pair() {
        let (realm, mut rows) = rows();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json"
        ))
        .unwrap();
        let mut envelope: arkret_models_crypto::EncryptedEnvelope =
            serde_json::from_value(fixture["kat"]["envelope"].clone()).unwrap();
        envelope.content_type = "application/vnd.arkret.strand-metadata+json".into();
        let CurrentState::Value { value, .. } = &mut rows[0];
        value.as_object_mut().unwrap().remove("metadata");
        value["encrypted_metadata"] = serde_json::to_value(&envelope).unwrap();
        let CurrentState::Value { value, .. } = &mut rows[1];
        value["metadata_context"] = json!({"source":value["source"],"event_kind":"ak.strand.update","signer_actor_id":ActorId::service(arkret_wire::DidCoreId::new("ak:did_core:web:calendar.example").unwrap()),"payload_digest":envelope.payload_digest().unwrap()});
        validate_calendar_current_pairs(&realm, &rows).unwrap();
        for (field, replacement) in [
            (
                "payload_digest",
                json!(arkret_wire::Hash::new(format!("sha256:{}", "11".repeat(32))).unwrap()),
            ),
            ("event_kind", json!("ak.message.create")),
            (
                "signer_actor_id",
                json!({"kind":"service","service_id":"invalid"}),
            ),
        ] {
            let mut bad = rows.clone();
            let CurrentState::Value { value, .. } = &mut bad[1];
            value["metadata_context"][field] = replacement;
            assert!(validate_calendar_current_pairs(&realm, &bad).is_err());
        }
        let mut duplicate = rows.clone();
        duplicate.push(rows[1].clone());
        assert!(validate_calendar_current_pairs(&realm, &duplicate).is_err());
    }
    #[test]
    fn calendar_nullable_source_and_context_are_required_closed_members() {
        let (_, rows) = rows();
        let CurrentState::Value { value, .. } = &rows[1];
        for member in ["source", "metadata_context"] {
            let mut bad = value.clone();
            bad.as_object_mut().unwrap().remove(member);
            assert!(serde_json::from_value::<CalendarScheduleSourceValue>(bad).is_err());
        }
        let mut empty = value.clone();
        empty["source"] = json!(null);
        serde_json::from_value::<CalendarScheduleSourceValue>(empty).unwrap();
    }
}

/// Only a verified same-cut read can yield a mode; a missing snapshot is unknown.
pub fn agent_interaction_from_verified_exact_read(
    outcome: &ExactCurrentStateReadResponseBody,
    realm_id: &RealmId,
    agent: &AccountId,
    controller: &AccountId,
    governance_generation: u64,
) -> Result<(
    arkret_models_collaboration::agent_interaction::AgentInteractionMode,
    Option<CurrentRevision>,
)> {
    let selector = AgentInteractionExactCurrentSelector::new(agent.clone());
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        selector: ExactCurrentStateSelector::AgentInteraction(selector),
    };
    outcome.validate_for_request(&request, governance_generation)?;
    match outcome {
        ExactCurrentStateReadResponseBody::NeverWritten { .. } => Ok((
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Private,
            None,
        )),
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::AgentInteraction(entry),
            ..
        } if &entry.value.controller_account_id == controller => {
            Ok((entry.value.interaction_mode, Some(entry.revision.clone())))
        }
        _ => Err(WireError::Protocol(
            "Agent interaction controller binding differs from current ownership".into(),
        )),
    }
}
