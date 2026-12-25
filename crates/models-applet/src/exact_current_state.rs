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
                r"ak:policy:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})|",
                r"ak:blob:[A-Za-z0-9_-]{44}|did:[^\s]+|(sha256|blake3):[0-9a-f]{64})$"
            ))
            .expect("formal object_ref regex is valid")
        });
        if !pattern.is_match(&value)
            || (value.starts_with("ak:blob:") && arkret_wire::BlobRef::new(&value).is_err())
        {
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
pub enum AppletPublicBotSurfaceSelectorKind {
    AppletPublicBotSurface,
}

/// Counterpart: `exact-current-state-read.schema.json#/$defs/applet_public_bot_surface_selector`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletPublicBotSurfaceSelector {
    pub kind: AppletPublicBotSurfaceSelectorKind,
    pub actor_id: arkret_wire::ActorId,
}

impl AppletPublicBotSurfaceSelector {
    pub fn new(actor_id: arkret_wire::ActorId) -> Result<Self> {
        let Some(realm_actor) = actor_id.as_realm_actor_id() else {
            return Err(WireError::Protocol(
                "applet_public_bot_surface selector requires a Realm Bot actor_id".into(),
            ));
        };
        realm_actor.validate()?;
        Ok(Self {
            kind: AppletPublicBotSurfaceSelectorKind::AppletPublicBotSurface,
            actor_id,
        })
    }
}

/// Counterpart: `exact-current-state-read.schema.json#/$defs/applet_public_bot_surface_profile`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletPublicBotSurfaceProfile {
    pub display_name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub avatar_blob_ref: Option<arkret_wire::BlobRef>,
}

/// Counterpart: `exact-current-state-read.schema.json#/$defs/applet_public_bot_surface_value`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletPublicBotSurfaceValue {
    pub applet_id: arkret_wire::AppletId,
    pub service_id: arkret_wire::DidCoreId,
    pub registration_event_id: EventId,
    pub registration_epoch: arkret_wire::Hash,
    pub profile: AppletPublicBotSurfaceProfile,
    pub widget_commands_allowed: bool,
    pub allowed_command_keys: Vec<String>,
}

impl AppletPublicBotSurfaceValue {
    pub fn validate(&self) -> Result<()> {
        arkret_wire::validate_single_line_display_text(&self.profile.display_name, 128)?;
        if self.allowed_command_keys.is_empty()
            || self.allowed_command_keys.len() > crate::applet::MAX_COMMAND_CATALOG_COMMANDS
            || self
                .allowed_command_keys
                .iter()
                .any(|key| !crate::applet::is_valid_applet_command_key(key))
            || self
                .allowed_command_keys
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(WireError::Protocol(
                "applet_public_bot_surface allowed_command_keys must be non-empty, valid, and strictly sorted"
                    .into(),
            ));
        }
        Ok(())
    }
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
pub enum AgentRequestSelectorKind {
    #[serde(rename = "agent_action_request_decision")]
    AgentActionRequestDecision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequestSelector {
    pub kind: AgentRequestSelectorKind,
    pub controller_actor_id: arkret_wire::ActorId,
    pub realm_id: RealmId,
    pub request_event_id: EventId,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentAgentActionRequestDecision {
    pub selector: AgentRequestSelector,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub revision: Option<CurrentRevision>,
    pub value: arkret_wire::AgentActionRequestDecision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExactCurrentStateSelector {
    MlsGroup(MlsGroupExactCurrentSelector),
    ActorProfileRealmOverride(ActorProfileRealmOverrideSelector),
    MemberJoinOrigin(MemberJoinOriginSelector),
    MemberCleanupBasis(MemberCleanupBasisSelector),
    AppletPublicBotSurface(AppletPublicBotSurfaceSelector),
    Sidecar(SidecarExactSelector),
    Relation(RelationExactCurrentSelector),
    StrandWatch(arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentSelector),
    ModerationState(ModerationStateExactCurrentSelector),
    AgentInteraction(AgentInteractionExactCurrentSelector),
    AgentActionRequestDecision(AgentRequestSelector),
    CapabilityGrant(CapabilityGrantExactCurrentSelector),
    AppletRegistration(AppletRegistrationExactCurrentSelector),
    Policy(PolicyExactCurrentSelector),
    CalendarScheduleSource(CalendarScheduleSourceExactSelector),
    ObjectRedaction(ObjectRedactionSelector),
    MessageRevision(MessageRevisionSelector),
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
        control_event_id: arkret_wire::EventId,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SidecarExactValue {
    Sidecar(arkret_models_collaboration::sidecar::Sidecar),
    Context(arkret_models_collaboration::events_payloads::SidecarContextAttachPayload),
    ExchangeControls(arkret_models_crypto::EncryptedEnvelope),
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
                SidecarExactSelector::SidecarExchangeControls {
                    strand_id,
                    control_event_id,
                },
                SidecarExactValue::ExchangeControls(value),
                SidecarExactSelector::SidecarExchangeControls {
                    strand_id: expected,
                    control_event_id: expected_event,
                },
            ) => {
                strand_id == expected
                    && control_event_id == expected_event
                    && value.validate().is_ok()
            }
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
            SidecarExactSelector::SidecarExchangeControls {
                strand_id,
                control_event_id,
            } => CurrentSelector::SidecarExchangeControls {
                realm_id,
                control_event_id: control_event_id.clone(),
                strand_id: strand_id.clone(),
            },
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
                control_event_id,
                strand_id,
            } => (
                realm_id,
                SidecarExactSelector::SidecarExchangeControls {
                    strand_id,
                    control_event_id,
                },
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
            Self::MlsGroup(_) | Self::ActorProfileRealmOverride(_) => Ok(()),
            Self::Relation(selector) => selector.primary_conflict_domain.validate(),
            Self::StrandWatch(selector) => selector
                .watcher_actor_id
                .as_account_id()
                .ok_or_else(|| WireError::Protocol("strand watch requires an account".into()))?
                .validate(),
            Self::MemberJoinOrigin(row) => row.actor_id.validate(),
            Self::AgentActionRequestDecision(row) => row
                .controller_actor_id
                .as_account_id()
                .ok_or_else(|| WireError::Protocol("controller must be an account".into()))?
                .validate(),
            Self::MemberCleanupBasis(row) => row
                .actor_id
                .as_account_id()
                .ok_or_else(|| WireError::Protocol("cleanup selector requires an Account".into()))?
                .validate(),
            Self::AppletPublicBotSurface(row) => row
                .actor_id
                .as_realm_actor_id()
                .ok_or_else(|| {
                    WireError::Protocol(
                        "applet_public_bot_surface selector requires a Realm Bot".into(),
                    )
                })?
                .validate(),
            Self::Sidecar(_)
            | Self::ModerationState(_)
            | Self::AgentInteraction(_)
            | Self::Policy(_)
            | Self::AppletRegistration(_)
            | Self::CapabilityGrant(_)
            | Self::CalendarScheduleSource(_)
            | Self::MessageRevision(_) => Ok(()),
            Self::ObjectRedaction(ObjectRedactionSelector::ObjectRedaction { target_ref }) => {
                if !arkret_wire::is_object_ref(target_ref) {
                    return Err(WireError::Protocol("unsupported redaction target".into()));
                }
                Ok(())
            }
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MlsGroupExactScope {
    Realm { realm_id: RealmId },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MlsGroupExactCurrentSelector {
    MlsGroup { scope_ref: MlsGroupExactScope },
}

impl MlsGroupExactCurrentSelector {
    pub fn realm(realm_id: RealmId) -> Self {
        Self::MlsGroup {
            scope_ref: MlsGroupExactScope::Realm { realm_id },
        }
    }

    pub fn realm_id(&self) -> &RealmId {
        let Self::MlsGroup {
            scope_ref: MlsGroupExactScope::Realm { realm_id },
        } = self;
        realm_id
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentMlsGroup {
    pub selector: MlsGroupExactCurrentSelector,
    pub revision: CurrentRevision,
    pub value: arkret_wire::MlsGroupValue,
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
        if matches!(
            self.selector,
            ExactCurrentStateSelector::Sidecar(_)
                | ExactCurrentStateSelector::ActorProfileRealmOverride(_)
        ) && !matches!(self.stream_ref, StreamRef::Realm { .. })
        {
            return Err(WireError::Protocol(
                "exact-current selector requires a Realm stream".into(),
            ));
        }
        if let ExactCurrentStateSelector::AgentActionRequestDecision(row) = &self.selector
            && !matches!(&self.stream_ref, StreamRef::Realm { realm_id } if realm_id == &row.realm_id)
        {
            return Err(WireError::Protocol(
                "request decision Realm mismatch".into(),
            ));
        }
        if let ExactCurrentStateSelector::MlsGroup(selector) = &self.selector
            && !matches!(&self.stream_ref, StreamRef::Realm { realm_id } if realm_id == selector.realm_id())
        {
            return Err(WireError::Protocol(
                "MLS group requires its own Realm stream".into(),
            ));
        }
        if let ExactCurrentStateSelector::AppletPublicBotSurface(row) = &self.selector {
            let Some(realm_actor) = row.actor_id.as_realm_actor_id() else {
                return Err(WireError::Protocol(
                    "applet_public_bot_surface selector requires a Realm Bot".into(),
                ));
            };
            if !matches!(&self.stream_ref, StreamRef::Realm { realm_id } if realm_id == &realm_actor.realm_id)
            {
                return Err(WireError::Protocol(
                    "applet_public_bot_surface requires the owning Collaboration Realm stream"
                        .into(),
                ));
            }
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
        if let ExactCurrentStateSelector::AgentActionRequestDecision(row) = &self.selector
            && (row.realm_id != self.realm_id
                || row.controller_actor_id.as_account_id() != Some(&self.requester_account_id))
        {
            return Err(WireError::Protocol(
                "request decision owner mismatch".into(),
            ));
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorProfileRealmOverrideSelectorKind {
    ActorProfileRealmOverride,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorProfileRealmOverrideSelector {
    pub kind: ActorProfileRealmOverrideSelectorKind,
    pub actor_profile_id: arkret_wire::ActorProfileId,
}

pub use arkret_models_identity::ActorProfileRealmOverrideValue;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentActorProfileRealmOverride {
    pub selector: ActorProfileRealmOverrideSelector,
    pub revision: CurrentRevision,
    pub value: ActorProfileRealmOverrideValue,
}

impl CurrentActorProfileRealmOverride {
    pub fn validate(&self) -> Result<()> {
        self.value.validate()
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
    pub decision_event_id: EventId,
    pub issuer_id: arkret_wire::DidCoreId,
    pub decision: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub action: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reason_code: Option<String>,
    pub request_canonical_digest: arkret_wire::Hash,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<arkret_canonical::Timestamp>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationStateValue {
    pub active_decisions: Vec<ModerationDecisionEntry>,
}

#[cfg(test)]
mod calendar_current_pair_tests;

mod projection;
pub use projection::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MessageRevisionSelector {
    MessageRevision { message_id: arkret_wire::MessageId },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MessageRevisionValue {
    Create(Box<arkret_models_collaboration::events_payloads::message::MessageCreatePayload>),
    Revise(Box<arkret_models_collaboration::events_payloads::message::MessageRevisePayload>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentMessageRevision {
    pub selector: MessageRevisionSelector,
    pub revision: CurrentRevision,
    pub value: MessageRevisionValue,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectRedactionSelector {
    ObjectRedaction { target_ref: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentObjectRedaction {
    pub selector: ObjectRedactionSelector,
    pub revision: CurrentRevision,
    pub value: arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue,
}
