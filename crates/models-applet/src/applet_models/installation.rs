use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallResponseBody {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub install_handle: String,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    #[serde(rename = "registration_event_id")]
    pub registration_event_ref: EventId,
    pub registration_epoch: Hash,
    #[serde(rename = "capability_grant_ids")]
    pub capability_grant_refs: Vec<GrantId>,
    pub effective_status: AppletInstallEffectiveStatus,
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
            || accepted != requested
            || requested.len() != basis.capability_grant_events.len()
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
    pub registration_event_id: EventId,
    pub planned_fence_refs: Vec<AppletFenceRef>,
}

impl AppletRevokePlan {
    pub fn fences(
        registration: &EventId,
        mode: AppletRevokeMode,
        runtime_fenced: bool,
        widget_fenced: bool,
    ) -> Vec<AppletFenceRef> {
        let mut refs = Vec::with_capacity(2);
        if !runtime_fenced && mode != AppletRevokeMode::RevokeWidgetOnly {
            refs.push(AppletFenceRef::new(
                registration.clone(),
                AppletFenceScope::Runtime,
            ));
        }
        if !widget_fenced && mode != AppletRevokeMode::RevokeRuntimeOnly {
            refs.push(AppletFenceRef::new(
                registration.clone(),
                AppletFenceScope::Widget,
            ));
        }
        refs
    }

    pub fn local_effects(&self) -> Result<(Vec<AppletFenceRef>, Vec<arkret_wire::WidgetTokenId>)> {
        let possible = Self::fences(&self.registration_event_id, self.revoke_mode, false, false);
        if self.planned_fence_refs.len() > 2
            || self
                .planned_fence_refs
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self
                .planned_fence_refs
                .iter()
                .any(|item| !possible.contains(item))
            || self.capability_revocations.len() > 64
            || self.membership_removals.len() > 64
            || self.widget_token_refs.len() > 256
            || self
                .widget_token_refs
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
            || self
                .widget_token_refs
                .iter()
                .any(|item| item.parse::<arkret_wire::WidgetTokenId>().is_err())
            || (self.revoke_mode == AppletRevokeMode::RevokeRuntimeOnly
                && !self.widget_token_refs.is_empty())
        {
            return Err(WireError::Protocol(
                "Invalid Applet revoke inventory or fence".into(),
            ));
        }
        let mut widget_tokens = Vec::with_capacity(self.widget_token_refs.len());
        for item in &self.widget_token_refs {
            widget_tokens.push(item.parse()?);
        }
        Ok((self.planned_fence_refs.clone(), widget_tokens))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokePreviewResponseBody {
    pub revoke_plan: AppletRevokePlan,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRevokeResponseBody {
    pub revoke_plan_digest: Hash,
    pub effective_stream_head: arkret_wire::CommitStreamHead,
    pub capability_revoke_commit_refs: Vec<CommittedEventRef>,
    pub membership_state_commit_refs: Vec<CommittedEventRef>,
    pub applied_fence_refs: Vec<AppletFenceRef>,
    pub revoked_widget_token_ids: Vec<arkret_wire::WidgetTokenId>,
}

impl AppletRevokeRequestBody {
    pub fn validate_shape(&self) -> Result<()> {
        let events = [
            &self.capability_revoke_events,
            &self.membership_state_events,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (group, kind) in events.into_iter().zip([
            arkret_wire::EventKind::CapabilityRevoke,
            arkret_wire::EventKind::MemberState,
        ]) {
            if group.len() > 64
                || (self.revoke_mode == AppletRevokeMode::RevokeWidgetOnly && !group.is_empty())
            {
                return Err(WireError::Protocol(
                    "Invalid Applet revoke Event count for mode".into(),
                ));
            }
            for submission in group {
                submission.validate_initial_admission()?;
                let event = &submission.event;
                if submission.mls_join_keypackage_grant.is_some()
                    || submission.mls_group_state_material.is_some()
                    || submission.agent_runtime_key_claim.is_some()
                    || submission.recovery_policy_approval.is_some()
                    || submission.request_attestation.is_some()
                    || submission.device_revoke_approval.is_some()
                    || submission.request_descriptor.is_some()
                    || submission.authority_locator_hints.is_some()
                    || event.actor_id.as_account_id().is_none()
                    || event.executed_by.is_some()
                    || event.applet_id.is_some()
                    || event.external_ref.is_some()
                    || !event.semantic_refs.is_empty()
                    || event
                        .authorization_ref
                        .as_ref()
                        .is_some_and(|id| id.as_str().parse::<GrantId>().is_err())
                    || event
                        .payload
                        .get("reason")
                        .and_then(serde_json::Value::as_str)
                        != Some(self.reason_code.as_str())
                    || (kind == arkret_wire::EventKind::MemberState
                        && event
                            .payload
                            .get("membership")
                            .and_then(serde_json::Value::as_str)
                            != Some("leave"))
                    || submission.event.kind != kind
                    || submission.event.scope_ref != self.effective_scope
                    || !seen.insert(&submission.event.event_id)
                {
                    return Err(WireError::Protocol(
                        "Invalid Applet revoke Event identity".into(),
                    ));
                }
                if let Some(votes) = &submission.approval_signatures {
                    if !(1..=16).contains(&votes.len()) {
                        return Err(WireError::Protocol(
                            "Applet revoke requires 1 to 16 approvals when present".into(),
                        ));
                    }
                    let digest = canonical::canonical_sha256(event)?;
                    for vote in votes {
                        vote.validate()?;
                        let input = &vote.input;
                        if input.operation
                            != arkret_wire::ServiceOperationId::SELF_APPLET_COMMAND_REVOKE_V1
                            || !matches!(&input.approval_target,arkret_wire::ApprovalTarget::Event{event_id} if event_id == &event.event_id)
                            || !matches!(
                                input.approval_context,
                                arkret_wire::ApprovalContext::Grant { .. }
                                    | arkret_wire::ApprovalContext::RealmGovernance {}
                            )
                            || input.request_canonical_digest.as_str() != digest
                            || input.initiating_actor_id != event.actor_id
                            || input.realm_id != event.require_realm_id()?
                        {
                            return Err(WireError::Protocol(
                                "approval does not bind this Applet revoke Event".into(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl AppletRevokeResponseBody {
    pub fn validate_for_applet(
        &self,
        _applet: &AppletId,
        request: &AppletRevokeRequestBody,
    ) -> Result<()> {
        // Only the plan binds registration_event_id to a particular Applet.
        self.validate_for_request(request)
    }

    pub fn validate_for_plan(
        &self,
        plan: &AppletRevokePlan,
        request: &AppletRevokeRequestBody,
    ) -> Result<()> {
        self.validate_for_applet(&plan.applet_id, request)?;
        let (planned_fences, planned_tokens) = plan.local_effects()?;
        if plan.service_id != request.service_id
            || plan.effective_scope != request.effective_scope
            || plan.reason_code != request.reason_code
            || plan.revoke_mode != request.revoke_mode
            || canonical::canonical_sha256(plan)? != request.revoke_plan_digest.as_str()
            || plan.capability_revocations.len() != request.capability_revoke_events.len()
            || plan.membership_removals.len() != request.membership_state_events.len()
            || self.applied_fence_refs != planned_fences
            || self.revoked_widget_token_ids != planned_tokens
        {
            return Err(WireError::Protocol(
                "Applet revoke receipt differs from its selected plan".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_request(&self, request: &AppletRevokeRequestBody) -> Result<()> {
        let invalid =
            || WireError::Protocol("Applet revoke receipt differs from its request".into());
        request.validate_shape()?;
        let head = &self.effective_stream_head;
        let stream = arkret_wire::StreamRef::from_scope(&request.effective_scope, None)?;
        let count =
            self.capability_revoke_commit_refs.len() + self.membership_state_commit_refs.len();
        if self.revoke_plan_digest != request.revoke_plan_digest
            || head.stream_ref != stream
            || !matches!(stream, arkret_wire::StreamRef::Realm { .. })
            || self.capability_revoke_commit_refs.len() != request.capability_revoke_events.len()
            || self.membership_state_commit_refs.len() != request.membership_state_events.len()
            || self.capability_revoke_commit_refs.len() > 64
            || self.membership_state_commit_refs.len() > 64
            || self.applied_fence_refs.len() > 2
            || self
                .applied_fence_refs
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || self.revoked_widget_token_ids.len() > 256
            || self
                .revoked_widget_token_ids
                .windows(2)
                .any(|pair| pair[0].as_str().as_bytes() >= pair[1].as_str().as_bytes())
            || (request.revoke_mode == AppletRevokeMode::RevokeRuntimeOnly
                && !self.revoked_widget_token_ids.is_empty())
            || (request.revoke_mode == AppletRevokeMode::RevokeWidgetOnly && count != 0)
        {
            return Err(invalid());
        }
        let mut registration: Option<&EventId> = None;
        for fence in &self.applied_fence_refs {
            if registration
                .replace(&fence.registration_event_id)
                .is_some_and(|old| old != &fence.registration_event_id)
                || (fence.fence_scope == AppletFenceScope::Runtime
                    && request.revoke_mode == AppletRevokeMode::RevokeWidgetOnly)
                || (fence.fence_scope == AppletFenceScope::Widget
                    && request.revoke_mode == AppletRevokeMode::RevokeRuntimeOnly)
            {
                return Err(invalid());
            }
        }
        let mut position = head
            .stream_position
            .checked_sub(count as u64)
            .ok_or_else(invalid)?;
        let mut events = std::collections::BTreeSet::new();
        let mut commits = std::collections::BTreeSet::new();
        for (reference, submission) in self
            .capability_revoke_commit_refs
            .iter()
            .chain(&self.membership_state_commit_refs)
            .zip(
                request
                    .capability_revoke_events
                    .iter()
                    .chain(&request.membership_state_events),
            )
        {
            position += 1;
            if reference.event_id != submission.event.event_id
                || reference.stream_ref != stream
                || arkret_wire::StreamRef::from_scope(&submission.event.scope_ref, None)? != stream
                || reference.stream_position != position
                || (position == head.stream_position && reference.commit_id != head.commit_id)
                || !events.insert(&reference.event_id)
                || !commits.insert(&reference.commit_id)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}
