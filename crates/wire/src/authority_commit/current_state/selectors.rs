use super::*;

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
pub struct PolicyActionName(pub(super) String);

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
pub struct RealmPolicyActionId(pub(super) String);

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

    pub(super) fn project_value(&self, realm_id: &RealmId, materialize: bool) -> Result<Self> {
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

    pub(super) fn project_value(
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

pub(super) enum RestoredMember {
    Constant(&'static str),
    Realm,
    Selector(&'static str),
}

pub(super) struct CurrentValueProjection {
    pub(super) kind: &'static str,
    pub(super) restore: &'static [(&'static str, RestoredMember)],
    pub(super) allowed: &'static [&'static str],
    pub(super) required: &'static [&'static str],
    pub(super) extensions: bool,
}

impl CurrentValueProjection {
    pub(super) fn validate(&self, value: &serde_json::Map<String, Value>) -> Result<()> {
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
