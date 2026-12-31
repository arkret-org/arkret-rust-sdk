use super::*;

impl ModerationStateValue {
    pub fn validate(&self) -> Result<()> {
        let rows = &self.active_decisions;
        if rows.len() > 1024
            || rows
                .windows(2)
                .any(|p| p[0].decision_event_id.as_str() >= p[1].decision_event_id.as_str())
            || rows.iter().any(|d| {
                !matches!(
                    d.decision.as_str(),
                    "hard_deny" | "quarantine" | "require_review"
                )
            })
        {
            return Err(WireError::Protocol(
                "invalid active moderation decisions".into(),
            ));
        }
        Ok(())
    }

    pub fn active_decision_at(
        &self,
        id: &EventId,
        at: arkret_canonical::Timestamp,
    ) -> Option<&str> {
        self.active_decisions
            .iter()
            .find(|d| &d.decision_event_id == id && d.expires_at.is_none_or(|t| t > at))
            .map(|d| d.decision.as_str())
    }

    /// Physical row length and effective length after reserving pending replacements.
    pub fn row_bytes(&self, target: &str, revision: &CurrentRevision) -> Result<(usize, usize)> {
        #[derive(Serialize)]
        struct Row<'a> {
            selector: ModerationStateExactCurrentSelector,
            revision: &'a CurrentRevision,
            value: &'a ModerationStateValue,
        }
        let row = Row {
            selector: ModerationStateExactCurrentSelector {
                kind: ModerationStateExactCurrentSelectorKind::ModerationState,
                target_ref: ExactModerationTargetRef::new(target)?,
            },
            revision,
            value: self,
        };
        fn size(value: &impl Serialize) -> Result<usize> {
            arkret_canonical::canonical_json_bytes(value)
                .map(|bytes| bytes.len())
                .map_err(|e| WireError::Protocol(e.to_string()))
        }
        let physical = size(&row)?;
        let mut effective = physical;
        for entry in self
            .active_decisions
            .iter()
            .filter(|e| e.decision == "require_review")
        {
            effective += 960usize.saturating_sub(size(entry)?);
        }
        Ok((physical, effective))
    }

    /// Durable authority writes and replica replay must bind the exact new revision.
    pub fn apply_at_commit(
        self,
        id: &EventId,
        assertion: &ModerationAssertionValue,
        at: arkret_canonical::Timestamp,
        revision: &CurrentRevision,
    ) -> Result<Self> {
        let next = self.apply(id, assertion, at)?;
        let (physical, effective) = next.row_bytes(assertion.target_ref(), revision)?;
        let limit = match assertion {
            ModerationAssertionValue::Decision(d) if d.decision == "hard_deny" => 1_032_192,
            ModerationAssertionValue::Decision(_) => 262_144,
            _ => usize::MAX,
        };
        if physical > 1_048_576 || effective > limit {
            return Err(WireError::Protocol("state_entry_limit_exceeded".into()));
        }
        Ok(next)
    }

    /// In-memory semantic fold. Use apply_at_commit for durable admission.
    pub fn apply(
        mut self,
        id: &EventId,
        assertion: &ModerationAssertionValue,
        at: arkret_canonical::Timestamp,
    ) -> Result<Self> {
        self.validate()?;
        let rows = &mut self.active_decisions;
        rows.retain(|d| d.expires_at.is_none_or(|t| t > at));
        let invalid =
            || WireError::Protocol("failed_precondition: invalid moderation transition".into());
        let next = match assertion {
            ModerationAssertionValue::Decision(d) => {
                if d.effective_at.is_some_and(|t| t > at) || d.expires_at.is_some_and(|t| t <= at) {
                    return Err(invalid());
                }
                if d.decision == "hard_deny"
                    && d.expires_at.is_none()
                    && rows.iter().any(|r| {
                        r.issuer_id == d.issuer_id
                            && r.action == d.action
                            && r.decision == "hard_deny"
                            && r.expires_at.is_none()
                    })
                {
                    return Err(WireError::Protocol(
                        "duplicate_conflict: permanent hard deny".into(),
                    ));
                }
                if rows.len() >= if d.decision == "hard_deny" { 1024 } else { 256 } {
                    return Err(WireError::Protocol("state_entry_limit_exceeded".into()));
                }
                Some(ModerationDecisionEntry {
                    decision_event_id: id.clone(),
                    issuer_id: d.issuer_id.clone(),
                    decision: d.decision.clone(),
                    action: d.action.clone(),
                    reason_code: d.reason_code.clone(),
                    request_canonical_digest: d.request_canonical_digest.clone(),
                    expires_at: d.expires_at,
                })
            }
            ModerationAssertionValue::Lift(l) => {
                if l.effective_at.is_some_and(|t| t > at) {
                    return Err(invalid());
                }
                let i = rows
                    .iter()
                    .position(|r| {
                        r.decision_event_id == l.decision_ref && r.decision != "require_review"
                    })
                    .ok_or_else(invalid)?;
                rows.remove(i);
                None
            }
            ModerationAssertionValue::Resolve(r) => {
                r.validate()?;
                let pending = |d: &ModerationDecisionEntry| {
                    d.decision == "require_review"
                        && d.request_canonical_digest == r.request_canonical_digest
                };
                if r.expires_at.is_some_and(|t| t <= at)
                    || !rows
                        .iter()
                        .filter(|d| pending(d))
                        .map(|d| &d.decision_event_id)
                        .eq(r.decision_refs.iter())
                {
                    return Err(invalid());
                }
                rows.retain(|d| !pending(d));
                let verb = match r.resolution {
                    ModerationReviewResolution::Allow => return Ok(self),
                    ModerationReviewResolution::Quarantine => "quarantine",
                    ModerationReviewResolution::HardDeny => "hard_deny",
                };
                Some(ModerationDecisionEntry {
                    decision_event_id: id.clone(),
                    issuer_id: r.issuer_id.clone(),
                    decision: verb.into(),
                    action: r.action.clone(),
                    reason_code: r.reason_code.clone(),
                    request_canonical_digest: r.request_canonical_digest.clone(),
                    expires_at: r.expires_at,
                })
            }
        };
        if let Some(entry) = next {
            let index = rows
                .binary_search_by(|d| d.decision_event_id.as_str().cmp(id.as_str()))
                .err()
                .ok_or_else(invalid)?;
            rows.insert(index, entry);
        }
        self.validate()?;
        Ok(self)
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
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum ExactCurrentState {
    MlsGroup(CurrentMlsGroup),
    ActorProfileRealmOverride(CurrentActorProfileRealmOverride),
    MemberJoinOrigin(CurrentMemberJoinOrigin),
    Sidecar(SidecarExactCurrentState),
    Relation(CurrentRelation),
    StrandWatch(arkret_models_collaboration::strand_watch_operations::CurrentStrandWatch),
    ModerationState(CurrentModerationState),
    AgentInteraction(CurrentAgentInteraction),
    AgentActionRequestDecision(CurrentAgentActionRequestDecision),
    CapabilityGrant(CurrentCapabilityGrant),
    AppletRegistration(CurrentAppletRegistration),
    Policy(CurrentPolicy),
    CalendarScheduleSource(CurrentCalendarScheduleSource),
    ObjectRedaction(CurrentObjectRedaction),
    MessageRevision(CurrentMessageRevision),
}

impl ExactCurrentState {
    /// Structural cut binding shared by exact reads and Applet material supply.
    /// This does not grant either read authority or authenticate the head.
    pub(crate) fn validate_covering_head(&self, head: &CommitStreamHead) -> Result<()> {
        let Some(revision) = self.revision() else {
            return Ok(());
        };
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

    pub(super) fn revision(&self) -> Option<&CurrentRevision> {
        Some(match self {
            Self::AgentActionRequestDecision(row) => return row.revision.as_ref(),
            Self::MlsGroup(entry) => &entry.revision,
            Self::ActorProfileRealmOverride(entry) => &entry.revision,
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
            Self::MessageRevision(entry) => &entry.revision,
            Self::ObjectRedaction(entry) => &entry.revision,
        })
    }

    pub(super) fn matches_selector(&self, requested: &ExactCurrentStateSelector) -> bool {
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
            Self::ObjectRedaction(entry),
            ExactCurrentStateSelector::ObjectRedaction(selector),
        ) = (self, requested)
        {
            return &entry.selector == selector;
        }
        if let (
            Self::MessageRevision(entry),
            ExactCurrentStateSelector::MessageRevision(selector),
        ) = (self, requested)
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
            Self::AgentActionRequestDecision(entry),
            ExactCurrentStateSelector::AgentActionRequestDecision(selector),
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
            (Self::ActorProfileRealmOverride(entry),ExactCurrentStateSelector::ActorProfileRealmOverride(selector)) if &entry.selector==selector
        ) || matches!((self,requested),
            (Self::MlsGroup(entry), ExactCurrentStateSelector::MlsGroup(selector)) if &entry.selector == selector
        ) || matches!((self,requested),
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

    pub(super) fn validate_value(&self, realm_id: &RealmId) -> Result<()> {
        match self {
            Self::MlsGroup(entry) => {
                let value = &entry.value;
                if entry.selector.realm_id() != realm_id
                    || !matches!(&value.effective_scope, arkret_wire::ScopeRef::Realm { realm_id: id } if id == realm_id)
                    || value.covered_key_access_revision > value.current_key_access_revision
                    || (value.epoch == 0)
                        != (value.genesis_event_ref == value.current_mls_commit_event_ref)
                {
                    return Err(WireError::Protocol(
                        "inconsistent exact MLS group state".into(),
                    ));
                }
                Ok(())
            }
            Self::ActorProfileRealmOverride(entry) => entry.validate(),
            Self::ObjectRedaction(entry) => {
                let ObjectRedactionSelector::ObjectRedaction { target_ref } = &entry.selector;
                entry
                    .value
                    .validate_at_revision(target_ref, &entry.revision)?;
                entry.value.validate_realm(realm_id)
            }
            Self::MemberJoinOrigin(_) | Self::StrandWatch(_) | Self::MessageRevision(_) => Ok(()),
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
            Self::AgentActionRequestDecision(entry) => {
                use arkret_wire::AgentActionRequestDecision::*;
                match (&entry.value, &entry.revision) {
                    (
                        Approved {
                            request_event_id,
                            commit_id,
                            ..
                        },
                        Some(revision),
                    ) if request_event_id == &entry.selector.request_event_id
                        && commit_id == &revision.commit_id
                        && &entry.selector.realm_id == realm_id =>
                    {
                        Ok(())
                    }
                    (
                        ClosedExpired {
                            request_event_id, ..
                        },
                        None,
                    ) if request_event_id == &entry.selector.request_event_id
                        && &entry.selector.realm_id == realm_id =>
                    {
                        Ok(())
                    }
                    _ => Err(WireError::Protocol(
                        "inconsistent request decision revision".into(),
                    )),
                }
            }
            Self::AgentInteraction(_) => Ok(()),
            Self::Relation(entry) => entry.relation(realm_id).map(|_| ()),
            Self::ModerationState(entry) => entry.value.validate(),
        }
    }
}

/// Closed absence selector; moderation has no never-written create opening.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NeverWrittenExactCurrentSelector {
    MlsGroup(MlsGroupExactCurrentSelector),
    ActorProfileRealmOverride(ActorProfileRealmOverrideSelector),
    Sidecar(SidecarExactSelector),
    AppletRegistration(AppletRegistrationExactCurrentSelector),
    Policy(PolicyExactCurrentSelector),
    Relation(RelationExactCurrentSelector),
    StrandWatch(arkret_models_collaboration::strand_watch_operations::StrandWatchCurrentSelector),
    AgentInteraction(AgentInteractionExactCurrentSelector),
    AgentActionRequestDecision(AgentRequestSelector),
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
    AppletPublicBotSurface {
        realm_id: RealmId,
        selector: AppletPublicBotSurfaceSelector,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        effective_stream_head: CommitStreamHead,
        surface: AppletPublicBotSurfaceValue,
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
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        carrier_event_ref: Option<arkret_wire::CommittedEventRef>,
    },
    NeverWritten {
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        effective_stream_head: CommitStreamHead,
        selector: NeverWrittenExactCurrentSelector,
    },
}

/// Check the authenticated station route and the optional, unsigned
/// Source-Service-ID assertions before decoding an exact peer response.
/// Supply every physical field value from this TLS exchange without joining.
pub fn validate_peer_exact_source<'a>(
    governor: &arkret_wire::DidCoreId,
    authenticated_endpoint: &arkret_wire::DidCoreId,
    fields: impl IntoIterator<Item = &'a [u8]>,
) -> Result<()> {
    let mut fields = fields.into_iter();
    if authenticated_endpoint != governor
        || fields
            .next()
            .is_some_and(|v| v.contains(&b',') || v != governor.as_str().as_bytes())
        || fields.next().is_some()
    {
        return Err(WireError::Protocol("revision_unavailable".into()));
    }
    Ok(())
}

impl ExactCurrentStateReadResponseBody {
    /// Validate the current disclosure baseline for a historically verified scan item.
    /// The caller authenticates the peer against the pinned authority before decoding.
    pub fn validate_scan_redaction(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        authority_generation: u64,
        commit: &arkret_wire::StreamCommit,
        event: &arkret_wire::Event,
    ) -> Result<()> {
        let unavailable = || WireError::Protocol("revision_unavailable".into());
        self.validate_for_request(request, authority_generation)
            .map_err(|_| unavailable())?;
        let Self::Present {
            current_state: ExactCurrentState::ObjectRedaction(entry),
            ..
        } = self
        else {
            return Err(unavailable());
        };
        let ObjectRedactionSelector::ObjectRedaction { target_ref } = &entry.selector;
        let key = match event.kind {
            arkret_wire::EventKind::MessageRedact => "message_id",
            arkret_wire::EventKind::Redaction if target_ref.starts_with("ak:event:") => {
                "target_ref"
            }
            _ => return Err(unavailable()),
        };
        let dot = CanonicalEventDot::new(event.event_id.clone(), 0).map_err(|_| unavailable())?;
        if commit.governance_generation > authority_generation
            || commit.event_ref != event.event_id
            || event.realm_id().as_ref() != commit.stream_ref.realm_id()
            || commit.stream_ref != request.stream_ref
            || !matches!(request.stream_ref, StreamRef::Realm { .. })
            || event.payload.get(key).and_then(|v| v.as_str()) != Some(target_ref.as_str())
            || entry.revision.stream_position < commit.stream_position
            || (entry.revision.stream_position == commit.stream_position
                && entry.revision.commit_id != commit.commit_id)
            || !entry.value.assertions.iter().any(|a| {
                a.tag_id == dot && serde_json::json!(a.value) == serde_json::json!(event.payload)
            })
        {
            return Err(unavailable());
        }
        Ok(())
    }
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
        if let Self::AppletPublicBotSurface {
            realm_id,
            selector,
            governance_generation,
            effective_stream_head,
            surface,
        } = self
        {
            let expected_stream = StreamRef::Realm {
                realm_id: realm_id.clone(),
            };
            if !matches!(&request.selector, ExactCurrentStateSelector::AppletPublicBotSurface(requested) if requested == selector)
                || request.stream_ref != expected_stream
                || effective_stream_head.stream_ref != expected_stream
                || expected_governance_generation != *governance_generation
            {
                return Err(WireError::Protocol(
                    "applet_public_bot_surface answer differs from requested Realm cut".into(),
                ));
            }
            surface.validate()?;
            return Ok(());
        }
        let (generation, head) = match self {
            Self::MemberCleanupBasis { .. } | Self::AppletPublicBotSurface { .. } => unreachable!(),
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
            Self::MemberCleanupBasis { .. } | Self::AppletPublicBotSurface { .. } => unreachable!(),
            Self::NeverWritten { selector, .. } => {
                if matches!(
                    selector,
                    NeverWrittenExactCurrentSelector::AppletRegistration(_)
                        | NeverWrittenExactCurrentSelector::ActorProfileRealmOverride(_)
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
                    && !matches!((&request.selector,selector),(ExactCurrentStateSelector::ActorProfileRealmOverride(requested),NeverWrittenExactCurrentSelector::ActorProfileRealmOverride(actual)) if requested==actual)
                    && !matches!((&request.selector,selector),(ExactCurrentStateSelector::MlsGroup(requested),NeverWrittenExactCurrentSelector::MlsGroup(actual)) if requested==actual)
                    && !matches!((&request.selector,selector),(ExactCurrentStateSelector::StrandWatch(requested),NeverWrittenExactCurrentSelector::StrandWatch(actual)) if requested==actual)
                    && !matches!((&request.selector, selector), (ExactCurrentStateSelector::AgentActionRequestDecision(requested), NeverWrittenExactCurrentSelector::AgentActionRequestDecision(actual)) if requested == actual)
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
                carrier_event_ref,
                ..
            } => {
                match (entry, carrier_event_ref) {
                    (ExactCurrentState::MessageRevision(row), Some(carrier)) => {
                        let MessageRevisionSelector::MessageRevision { message_id } = &row.selector;
                        let target_matches = match &row.value {
                            MessageRevisionValue::Create(_) => {
                                &arkret_wire::MessageId::from_event_id(&carrier.event_id)
                                    == message_id
                            }
                            MessageRevisionValue::Revise(payload) => {
                                &payload.message_id == message_id
                            }
                        };
                        if !target_matches
                            || carrier.stream_ref != request.stream_ref
                            || carrier.commit_id != row.revision.commit_id
                            || carrier.stream_position != row.revision.stream_position
                        {
                            return Err(WireError::Protocol(
                                "message carrier differs from exact revision".into(),
                            ));
                        }
                    }
                    (ExactCurrentState::MessageRevision(_), None) | (_, Some(_)) => {
                        return Err(WireError::Protocol(
                            "carrier required only for message revisions".into(),
                        ));
                    }
                    _ => (),
                }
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
pub fn validate_calendar_current_pairs(realm: &RealmId, entries: &[CurrentState]) -> Result<()> {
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

#[cfg(test)]
#[test]
fn scan_redaction_binds_current_generation_and_original_assertion() {
    use serde_json::{Value, json};
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/exact-current-state-read-fixture.json"
    ))
    .unwrap();
    let original: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/applet-management-source-fixture.json"
    ))
    .unwrap();
    let row = &original["governance_delivery_kats"]["source_rows"][0];
    for (case_id, kind) in [
        ("redaction_message_present", "ak.message.redact"),
        ("redaction_event_present", "ak.redaction"),
    ] {
        let mut raw = fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["case_id"] == case_id)
            .unwrap()["instance"]
            .clone();
        raw["governance_generation"] = json!("1");
        let request = ExactCurrentStateReadRequestBody {
            stream_ref: serde_json::from_value(raw["effective_stream_head"]["stream_ref"].clone())
                .unwrap(),
            selector: serde_json::from_value(raw["current_state"]["selector"].clone()).unwrap(),
        };
        let response: ExactCurrentStateReadResponseBody =
            serde_json::from_value(raw.clone()).unwrap();
        let initial = &raw["current_state"]["value"]["assertions"][1];
        let mut event = row["event"].clone();
        event["kind"] = json!(kind);
        event["payload"] = initial["value"].clone();
        event["event_id"] = json!(
            initial["tag_id"]
                .as_str()
                .unwrap()
                .strip_suffix(":0")
                .unwrap()
        );
        event["scope_ref"] = json!(request.stream_ref);
        let mut event: arkret_wire::Event = serde_json::from_value(event).unwrap();
        let mut commit: arkret_wire::StreamCommit =
            serde_json::from_value(row["commit"].clone()).unwrap();
        commit.stream_ref = request.stream_ref.clone();
        commit.event_ref = event.event_id.clone();
        commit.governance_generation = 0;
        let position = raw["current_state"]["revision"]["stream_position"]
            .as_u64()
            .unwrap();
        commit.stream_position = position - 1;
        response
            .validate_scan_redaction(&request, 1, &commit, &event)
            .unwrap();
        assert!(
            response
                .validate_scan_redaction(&request, 2, &commit, &event)
                .is_err()
        );
        commit.governance_generation = 2;
        assert!(
            response
                .validate_scan_redaction(&request, 1, &commit, &event)
                .is_err()
        );
        commit.governance_generation = 0;
        commit.stream_position = position;
        assert!(
            response
                .validate_scan_redaction(&request, 1, &commit, &event)
                .is_err()
        );
        commit.commit_id =
            serde_json::from_value(raw["current_state"]["revision"]["commit_id"].clone()).unwrap();
        response
            .validate_scan_redaction(&request, 1, &commit, &event)
            .unwrap();
        let mut foreign = event.clone();
        foreign.scope_ref = arkret_wire::ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&event.event_id),
        };
        assert!(
            response
                .validate_scan_redaction(&request, 1, &commit, &foreign)
                .is_err()
        );
        let mut changed = initial["value"].clone();
        changed["preserve"] = json!([]);
        event.payload = serde_json::from_value(changed).unwrap();
        assert!(
            response
                .validate_scan_redaction(&request, 1, &commit, &event)
                .is_err()
        );
    }
}

#[cfg(test)]
#[test]
fn exact_source_requires_authenticated_endpoint_before_optional_header() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/redaction-fixture.json"
    ))
    .unwrap();
    let cases = fixture["exact_response_provenance_vectors"]
        .as_array()
        .unwrap();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let governor = serde_json::from_value(case["governor"].clone()).unwrap();
        let endpoint = serde_json::from_value(case["authenticated_endpoint"].clone()).unwrap();
        let mut fields: Vec<String> =
            serde_json::from_value(case["response_source_fields"].clone()).unwrap();
        if case["combine_with_comma"] == true {
            fields = vec![fields.join(", ")];
        }
        assert_eq!(
            validate_peer_exact_source(
                &governor,
                &endpoint,
                fields.iter().map(|field| field.as_bytes())
            )
            .is_err(),
            case["expected_stage"] == "channel",
            "{}",
            case["case_id"]
        );
    }
}
