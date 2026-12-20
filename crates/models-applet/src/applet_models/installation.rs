use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallResponseBody {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub install_id: String,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    #[serde(rename = "registration_event_id")]
    pub registration_event_ref: EventId,
    pub registration_epoch: Hash,
    #[serde(rename = "capability_grant_ids")]
    pub capability_grant_refs: Vec<GrantId>,
    #[serde(rename = "e2ee_authorization_event_ids")]
    pub e2ee_authorization_refs: Vec<EventId>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    #[serde(rename = "widget_policy_event_id")]
    pub widget_policy_ref: Option<EventId>,
    pub effective_status: AppletInstallEffectiveStatus,
    pub rejections: Vec<AppletScopeRejection>,
}

impl AppletInstallResponseBody {
    /// Bind an observed receipt to the submitted originals. Current authority
    /// and original Event disclosure still require their own verified reads.
    pub fn validate_for_request(&self, request: &AppletInstallRequestBody) -> Result<()> {
        let basis = &request.authoring_request_basis;
        let requested = basis
            .capability_grant_events
            .iter()
            .map(|event| GrantId::from_event_id(&event.event_id))
            .collect::<std::collections::BTreeSet<_>>();
        let accepted = self
            .capability_grant_refs
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        if self.applet_id != request.applet_package.applet_id
            || self.applet_id != basis.applet_id
            || self.service_id != basis.service_id
            || self.service_id != request.applet_package.service_id
            || self.registration_epoch != request.applet_package.registration_epoch
            || self.registration_event_ref != basis.registration_event.event_id
            || accepted.len() != self.capability_grant_refs.len()
            || !accepted.is_subset(&requested)
            || (basis.widget_policy.is_none() && self.widget_policy_ref.is_some())
            || self.e2ee_authorization_refs != request.e2ee_join_authorization_refs()?
            || (self.effective_status == AppletInstallEffectiveStatus::Installed
                && (!self.rejections.is_empty() || accepted != requested))
        {
            return Err(WireError::Protocol(
                "Applet installation receipt differs from its request".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePreviewRequestBody {
    pub effective_scope: ScopeRef,
    pub service_id: DidCoreId,
    pub reason_code: ReasonCode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revoke_mode: AppletRevokeMode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletCapabilityRevokeIntent {
    pub event_kind: String,
    pub grant_id: GrantId,
    /// Exact revision of the same active Grant selected by the governing
    /// Station's preview snapshot. This value is covered by the canonical
    /// revoke-plan digest and copied unchanged into the signed revoke Event.
    pub expected_commit_id: StreamCommitId,
    pub registration_epoch: Hash,
    pub reason_code: ReasonCode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletMembershipRemoveIntent {
    pub event_kind: String,
    #[serde(rename = "member_actor_id")]
    pub member_id: ActorId,
    pub membership: AppletManagedMembershipRemoval,
    pub reason_code: ReasonCode,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletManagedMembershipRemoval {
    Leave,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePlan {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub effective_scope: ScopeRef,
    pub registration_epoch: Hash,
    pub reason_code: ReasonCode,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub revoke_mode: AppletRevokeMode,
    pub capability_revocations: Vec<AppletCapabilityRevokeIntent>,
    pub membership_removals: Vec<AppletMembershipRemoveIntent>,
    pub widget_token_refs: Vec<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePreviewResponseBody {
    pub revoke_plan: AppletRevokePlan,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeSagaStatus {
    Complete,
    InProgress,
    PartiallyCompleted,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeEventEffectKind {
    CapabilityRevokeEvent,
    MembershipStateEvent,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeLocalEffectKind {
    WidgetTokenInvalidation,
    LocalAppletFence,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeSubmittedEventStatus {
    Pending,
    Rejected,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeCommittedEventStatus {
    Accepted,
    Duplicate,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletRevokeLocalEffectStatus {
    Pending,
    Accepted,
    Duplicate,
    Rejected,
}

/// Service-local revoke effect identity. Event and StreamCommit identifiers
/// are rejected because only Event admission can produce the corresponding
/// committed effect coordinate.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppletRevokeLocalEffectRef(pub(super) String);

impl AppletRevokeLocalEffectRef {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let Some(rest) = value.strip_prefix("ak:") else {
            return Err(WireError::Protocol(
                "Applet revoke local effect ref must start with ak:".to_owned(),
            ));
        };
        let Some((kind, payload)) = rest.split_once(':') else {
            return Err(WireError::Protocol(
                "Applet revoke local effect ref must contain a typed payload".to_owned(),
            ));
        };
        let valid_kind = !kind.is_empty()
            && kind != "event"
            && kind != "stream_commit"
            && kind.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_lowercase() || (index > 0 && (byte.is_ascii_digit() || byte == b'_'))
            });
        let valid_payload = !payload.is_empty()
            && payload.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'_' | b'~' | b':' | b'/' | b'-')
            });
        if !valid_kind || !valid_payload {
            return Err(WireError::Protocol(
                "Applet revoke local effect ref must be a non-Event typed resource".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for AppletRevokeLocalEffectRef {
    type Error = WireError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<AppletRevokeLocalEffectRef> for String {
    fn from(value: AppletRevokeLocalEffectRef) -> Self {
        value.0
    }
}

/// Durable effect reference returned by an Applet revoke saga.
///
/// Authority-accepted Event effects carry their exact commit coordinate;
/// local resource invalidations retain their protocol-typed resource string.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletRevokeEffectRef {
    CommittedEvent(CommittedEventRef),
    TypedResource(AppletRevokeLocalEffectRef),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeSubmittedEventStep {
    pub effect_kind: AppletRevokeEventEffectKind,
    pub submitted_event_id: EventId,
    pub status: AppletRevokeSubmittedEventStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeCommittedEventStep {
    pub effect_kind: AppletRevokeEventEffectKind,
    pub committed_event_ref: CommittedEventRef,
    pub status: AppletRevokeCommittedEventStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeLocalEffectStep {
    pub effect_kind: AppletRevokeLocalEffectKind,
    pub effect_ref: AppletRevokeLocalEffectRef,
    pub status: AppletRevokeLocalEffectStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletRevokeStep {
    SubmittedEvent(AppletRevokeSubmittedEventStep),
    CommittedEvent(AppletRevokeCommittedEventStep),
    LocalEffect(AppletRevokeLocalEffectStep),
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeResponseBody {
    pub operation_id: ProtocolOperationId,
    pub revoke_plan_digest: Hash,
    pub status: AppletRevokeSagaStatus,
    pub steps: Vec<AppletRevokeStep>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub revoked_refs: arkret_canonical::OptionalField<Vec<AppletRevokeEffectRef>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub rejections: arkret_canonical::OptionalField<Vec<AppletScopeRejection>>,
}

impl AppletRevokeResponseBody {
    pub fn validate_for_applet(
        &self,
        applet: &AppletId,
        request: &AppletRevokeRequestBody,
    ) -> Result<()> {
        self.validate_for_request(request)?;
        if self.steps.iter().any(|step| matches!(step, AppletRevokeStep::LocalEffect(step)
            if step.effect_kind == AppletRevokeLocalEffectKind::LocalAppletFence && step.effect_ref.as_str() != applet.as_str())) {
            return Err(WireError::Protocol("Applet revoke fence belongs to another Applet".into()));
        }
        Ok(())
    }

    pub fn validate_for_plan(
        &self,
        plan: &AppletRevokePlan,
        request: &AppletRevokeRequestBody,
    ) -> Result<()> {
        self.validate_for_applet(&plan.applet_id, request)?;
        let widget_refs = self
            .steps
            .iter()
            .filter_map(|step| match step {
                AppletRevokeStep::LocalEffect(step)
                    if step.effect_kind == AppletRevokeLocalEffectKind::WidgetTokenInvalidation =>
                {
                    Some(step.effect_ref.as_str())
                }
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>();
        if plan.service_id != request.service_id
            || plan.effective_scope != request.effective_scope
            || plan.reason_code != request.reason_code
            || plan.revoke_mode != request.revoke_mode
            || canonical::canonical_sha256(plan)? != request.revoke_plan_digest.as_str()
            || widget_refs != plan.widget_token_refs.iter().map(String::as_str).collect()
        {
            return Err(WireError::Protocol(
                "Applet revoke receipt differs from its selected plan".into(),
            ));
        }
        Ok(())
    }

    /// Validate all returned effect coordinates against the frozen producer
    /// request. A response is a receipt, not independent current authority.
    pub fn validate_for_request(&self, request: &AppletRevokeRequestBody) -> Result<()> {
        let invalid =
            || WireError::Protocol("Applet revoke receipt differs from its request".into());
        if self.revoke_plan_digest != request.revoke_plan_digest {
            return Err(invalid());
        }
        let expected = request
            .capability_revoke_events
            .iter()
            .map(|submission| {
                (
                    &submission.event.event_id,
                    AppletRevokeEventEffectKind::CapabilityRevokeEvent,
                )
            })
            .chain(request.membership_state_events.iter().map(|submission| {
                (
                    &submission.event.event_id,
                    AppletRevokeEventEffectKind::MembershipStateEvent,
                )
            }))
            .collect::<BTreeMap<_, _>>();
        let mut seen = std::collections::BTreeSet::new();
        let mut accepted = Vec::new();
        let mut local_refs = std::collections::BTreeSet::new();
        let mut fences = 0;
        let mut unfinished = false;
        for step in &self.steps {
            match step {
                AppletRevokeStep::SubmittedEvent(step) => {
                    if expected.get(&step.submitted_event_id) != Some(&step.effect_kind)
                        || !seen.insert(&step.submitted_event_id)
                    {
                        return Err(invalid());
                    }
                    unfinished = true;
                }
                AppletRevokeStep::CommittedEvent(step) => {
                    let reference = &step.committed_event_ref;
                    if expected.get(&reference.event_id) != Some(&step.effect_kind)
                        || !seen.insert(&reference.event_id)
                        || reference.stream_ref
                            != arkret_wire::StreamRef::from_scope(
                                &request
                                    .capability_revoke_events
                                    .iter()
                                    .chain(&request.membership_state_events)
                                    .find(|submission| {
                                        submission.event.event_id == reference.event_id
                                    })
                                    .ok_or_else(invalid)?
                                    .event
                                    .scope_ref,
                                None,
                            )?
                    {
                        return Err(invalid());
                    }
                    accepted.push(AppletRevokeEffectRef::CommittedEvent(reference.clone()));
                }
                AppletRevokeStep::LocalEffect(step) => {
                    if !local_refs.insert(&step.effect_ref) {
                        return Err(invalid());
                    }
                    if step.effect_kind == AppletRevokeLocalEffectKind::LocalAppletFence {
                        fences += 1;
                    }
                    match step.status {
                        AppletRevokeLocalEffectStatus::Accepted
                        | AppletRevokeLocalEffectStatus::Duplicate => accepted.push(
                            AppletRevokeEffectRef::TypedResource(step.effect_ref.clone()),
                        ),
                        _ => unfinished = true,
                    }
                }
            }
        }
        let expected_fences = usize::from(matches!(
            request.revoke_mode,
            AppletRevokeMode::RevokeAll | AppletRevokeMode::RevokeRuntimeOnly
        ));
        if fences != expected_fences
            || seen.len() != expected.len()
            || accepted.len() != self.revoked_refs.len()
            || accepted.iter().any(|reference| {
                self.revoked_refs
                    .iter()
                    .filter(|actual| *actual == reference)
                    .count()
                    != 1
            })
            || (self.status == AppletRevokeSagaStatus::Complete
                && (unfinished || !self.rejections.is_empty()))
        {
            return Err(invalid());
        }
        Ok(())
    }
}
