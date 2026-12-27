use super::*;

impl GrantConstraint {
    /// Reject grants that would require an approval on an action without
    /// a registered evidence carrier, before persisting the grant.
    pub fn validate_approval_actions(&self, actions: &[String]) -> Result<()> {
        if self.approval_principal_ids.len() > 8
            || self
                .approval_principal_ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.approval_principal_ids.len()
            || matches!(self.approval_threshold, Some(super::GrantApprovalThreshold::Count(n)) if n.get() > 8)
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid approval principal roster or threshold".into(),
            ));
        }
        if self.approval_required != Some(true) {
            return Ok(());
        }
        for action in actions {
            if !self.applies_to_actions.is_empty() && !self.applies_to_actions.contains(action) {
                continue;
            }
            if arkret_wire::CapabilityActionId::from_wire(action)
                .and_then(arkret_wire::registry_descriptors::approval_evidence_carrier_for_action)
                .is_none()
            {
                return Err(WireError::ProtocolCode {
                    code: arkret_wire::ErrorCode::SchemaViolation,
                    message: format!("approval_carrier_unregistered: {action}"),
                });
            }
        }
        Ok(())
    }

    /// Validate the scoped identifiers before using a directly constructed constraint.
    pub fn validate_identifiers(&self) -> Result<()> {
        if self.grantee_join_commit_id.is_some()
            && (self.constraint_kind != GrantConstraintKind::ScopeLimitation
                || self.effect != GrantConstraintEffect::Allow
                || self.constraint_subkind.is_some()
                || !self.applies_to_actions.is_empty())
        {
            return Err(WireError::Protocol(
                "member-origin grant lacks an exact current join constraint".into(),
            ));
        }
        for identifier in self.constraint_key.as_deref().into_iter().chain(
            self.allowed_session_chain_handles
                .iter()
                .map(String::as_str),
        ) {
            arkret_wire::validate_bounded_non_typed_identifier(identifier, 256)
                .map_err(|reason| WireError::Protocol(reason.into()))?;
        }
        if self.allowed_channel_bindings.is_some() || self.ghost_lookup_namespaces.is_some() {
            if self.constraint_kind != GrantConstraintKind::AuthorityControl
                || self.constraint_subkind != Some(GrantConstraintSubkind::AppletAuthority)
                || self.applet_id.is_none()
                || self.executed_by.is_none()
                || self.registration_epoch.is_none()
            {
                return Err(WireError::Protocol(
                    "Ghost bindings require exact Applet authority".into(),
                ));
            }
            if let Some(channels) = &self.allowed_channel_bindings {
                validate_binding_set(channels, GhostChannelBinding::validate)?;
            }
            if let Some(namespaces) = &self.ghost_lookup_namespaces {
                validate_binding_set(namespaces, GhostExternalNamespace::validate)?;
            }
        }
        if let Some(namespace) = &self.ghost_external_namespace {
            if self.constraint_subkind != Some(GrantConstraintSubkind::AppletAuthority) {
                return Err(WireError::Protocol(
                    "Ghost namespace requires an applet_authority constraint".into(),
                ));
            }
            namespace.validate()?;
        }
        Ok(())
    }

    /// Check the channel ceiling in addition to native parent/child authority checks.
    pub fn permits_gateway_child(&self, child: &Self) -> bool {
        let (Some(parent), Some(requested)) = (
            &self.allowed_channel_bindings,
            &child.allowed_channel_bindings,
        ) else {
            return false;
        };
        self.validate_identifiers().is_ok()
            && child.validate_identifiers().is_ok()
            && self.applet_id == child.applet_id
            && self.registration_epoch == child.registration_epoch
            && child.ghost_lookup_namespaces.is_none()
            && requested.iter().all(|binding| parent.contains(binding))
    }

    pub const SCHEMA: &'static str = SchemaId::GRANT_CONSTRAINT_V1;
    pub fn new(constraint_kind: GrantConstraintKind, effect: GrantConstraintEffect) -> Self {
        Self {
            constraint_key: None,
            grantee_join_commit_id: None,
            constraint_kind,
            effect,
            constraint_subkind: None,
            applies_to_actions: Vec::new(),
            not_before: None,
            expires_at: None,
            recurrence: None,
            max_duration_ms: None,
            max_session_duration_ms: None,
            message_edit_window_ms: None,
            message_redact_window_ms: None,
            redact_after_window_allowed: None,
            condition: None,
            allowed_write_fields: Vec::new(),
            denied_write_fields: Vec::new(),
            allowed_read_fields: Vec::new(),
            denied_read_fields: Vec::new(),
            sensitive_fields: Vec::new(),
            sensitive_handling: None,
            allowed_object_kinds: Vec::new(),
            denied_object_kinds: Vec::new(),
            allowed_space_kinds: Vec::new(),
            denied_space_kinds: Vec::new(),
            allowed_facets: Vec::new(),
            denied_facets: Vec::new(),
            allowed_strand_ids: Vec::new(),
            denied_strand_ids: Vec::new(),
            allowed_space_ids: Vec::new(),
            denied_space_ids: Vec::new(),

            allowed_session_chain_handles: Vec::new(),
            allowed_relation_kinds: Vec::new(),
            allowed_from_container_refs: Vec::new(),
            allowed_to_container_refs: Vec::new(),
            active_strand_count_override_allowed: None,
            allowed_tracks: Vec::new(),
            denied_tracks: Vec::new(),
            blob_presign_scope: None,
            allowed_data_labels: Vec::new(),
            allowed_endpoints: Vec::new(),
            max_authority_depth: None,
            authority_regrant_allowed: None,
            allowed_managed_actor_roles: Vec::new(),
            applet_id: None,
            executed_by: None,
            registration_epoch: None,
            ghost_external_namespace: None,
            allowed_channel_bindings: None,
            ghost_lookup_namespaces: None,
            blob_max_bytes: None,
            blob_presign_max_ttl_ms: None,
            max_total_blob_bytes: None,
            max_artifact_bytes: None,
            max_operation_count: None,
            period_ms: None,
            burst_operation_count: None,
            constraint_scope: None,
            max_resource_count: None,
            resource_kind: None,
            approval_required: None,
            approval_principal_ids: Vec::new(),
            approval_relation: None,
            timeout_ms: None,
            approval_threshold: None,
            required_claims: Vec::new(),
            trusted_claim_issuer_ids: Vec::new(),
            claim_refresh_required: None,
            claim_max_age_ms: None,
            allowed_history_access_values: Vec::new(),
            redacted_history_allowed: None,
            encryption_required: None,
            min_encryption_level: None,
            plaintext_fallback_allowed: None,
            audit_trail_required: None,
            key_rotation_period_ms: None,
            max_key_age_ms: None,
            key_backup_required: None,
            approved_key_issuer_ids: Vec::new(),
            extensions: XExtensionMap::default(),
        }
    }

    pub fn authority_control(max_authority_depth: u64, authority_regrant_allowed: bool) -> Self {
        let mut constraint = Self::new(
            GrantConstraintKind::AuthorityControl,
            GrantConstraintEffect::Allow,
        );
        constraint.max_authority_depth = Some(max_authority_depth);
        constraint.authority_regrant_allowed = Some(authority_regrant_allowed);
        constraint
    }

    /// Build the canonical Applet install grant binding from
    /// `constraint-schema.md` §7.3.
    pub fn applet_authority(
        applet_id: AppletId,
        executed_by: ActorId,
        registration_epoch: Hash,
    ) -> Self {
        let mut constraint = Self::new(
            GrantConstraintKind::AuthorityControl,
            GrantConstraintEffect::Allow,
        );
        constraint.constraint_subkind = Some(GrantConstraintSubkind::AppletAuthority);
        constraint.applet_id = Some(applet_id);
        constraint.executed_by = Some(executed_by);
        constraint.registration_epoch = Some(registration_epoch);
        constraint
    }
}

/// One entry of a grant's `issuer_authority_refs[]`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IssuerAuthorityRef {
    /// Controller-bounded execution source. It requires current ownership and
    /// exact join generations and must never be used as a regrant parent.
    OwnedAgent {
        realm_id: RealmId,
        controller_account_id: AccountId,
        controller_join_event_id: EventId,
        agent_join_event_id: EventId,
    },
    /// A grant the issuer holds. The issuer MUST be its subject and the ref
    /// MUST be active when the child is evaluated.
    Grant { grant_id: GrantId },
    /// A Realm authority root accepted by the governing Station. The current
    /// result revision used at acceptance is Station-local state, not wire.
    RealmRoot {
        realm_id: RealmId,
        #[serde(rename = "authority_event_id")]
        authority_event_ref: EventId,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        authority_generation: u64,
    },
}

impl IssuerAuthorityRef {
    /// The grant id this ref names, if it is a grant edge.
    #[must_use]
    pub fn grant_id(&self) -> Option<&str> {
        match self {
            Self::Grant { grant_id } => Some(grant_id.as_str()),
            Self::RealmRoot { .. } | Self::OwnedAgent { .. } => None,
        }
    }

    /// The authority generation this ref is anchored to, if it is a root.
    #[must_use]
    pub fn authority_generation(&self) -> Option<u64> {
        match self {
            Self::RealmRoot {
                authority_generation,
                ..
            } => Some(*authority_generation),
            Self::Grant { .. } | Self::OwnedAgent { .. } => None,
        }
    }
}

/// Identity of one committed authority source reached by a grant.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthorityRootRef {
    OwnedAgent {
        realm_id: RealmId,
        controller_account_id: AccountId,
        controller_join_event_id: EventId,
        agent_join_event_id: EventId,
    },
    RealmRoot {
        realm_id: RealmId,
        #[serde(rename = "authority_event_id")]
        authority_event_ref: EventId,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        authority_generation: u64,
    },
}

/// Reducer-derived lifecycle state of one capability grant current result.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityGrantStatus {
    Active,
    Revoked,
    Relinquished,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub id: GrantId,
    pub schema: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(rename = "issuer_actor_id")]
    pub issuer_id: ActorId,
    pub subject: CapabilitySubject,
    pub actions: Vec<String>,
    pub resources: Vec<WireResourceSelector>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub constraints: arkret_canonical::OptionalField<Vec<GrantConstraint>>,
    /// Station-derived lifecycle state. Producers cannot author this member;
    /// it is present on the materialized capability-grant current result.
    pub status: CapabilityGrantStatus,
    /// The authority this grant was issued under (`capabilities.md` §10).
    /// A `realm_root` entry is a rooted terminal; a `grant` entry is an edge.
    /// v1 has one grant shape, so this is the only thing that distinguishes a
    /// root controller's grant from a member re-granting what it holds.
    // Required by capability-grant.schema.json#/properties/subject/oneOf/1.  Do not add `default`
    // or `skip_serializing_if`: doing so lets a strongly typed grant silently
    // deserialize or serialize without its authority root/parent edge.
    pub issuer_authority_refs: Vec<IssuerAuthorityRef>,
    /// Absolute distance from a committed authority source. An owned Agent
    /// execution source has depth one and grants no Realm root control.
    pub authority_depth: u64,
    /// The single authority source shared by every accepted parent. An owned
    /// Agent source remains distinct from Realm root control and is terminal.
    /// This member is reducer-derived and absent from the create body.
    pub authority_root_ref: AuthorityRootRef,
    #[serde(with = "canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub updated_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub revoked_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub revoked_at: Option<Timestamp>,
    #[serde(default, flatten)]
    pub extensions: arkret_wire::XExtensionMap,
}

pub(crate) fn validate_ghost_lookup(
    actions: &[String],
    subject: &CapabilitySubject,
    constraints: &[GrantConstraint],
) -> Result<()> {
    let resolve = arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE;
    let mut lookup = constraints
        .iter()
        .filter(|c| c.ghost_lookup_namespaces.is_some());
    let binding = lookup.next();
    if !actions.iter().any(|action| action == resolve) && binding.is_none() {
        return Ok(());
    }
    let invalid = || WireError::Protocol("invalid direct Ghost lookup authority".into());
    let binding = binding.ok_or_else(invalid)?;
    if actions.len() != 1
        || actions[0] != resolve
        || lookup.next().is_some()
        || binding.effect != GrantConstraintEffect::Allow
        || !matches!(subject, CapabilitySubject::Actor(actor @ ActorId::Service { .. }) if Some(actor) == binding.executed_by.as_ref())
        || constraints
            .iter()
            .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
            .count()
            != 1
        || {
            let mut controls = constraints.iter().filter(|c| {
                c.constraint_kind == GrantConstraintKind::AuthorityControl
                    && c.constraint_subkind.is_none()
            });
            controls.next().is_some_and(|c| {
                c.effect != GrantConstraintEffect::Allow
                    || c.max_authority_depth != Some(0)
                    || c.authority_regrant_allowed.unwrap_or(false)
                    || !c.allowed_managed_actor_roles.is_empty()
            }) || controls.next().is_some()
        }
    {
        return Err(invalid());
    }
    binding.validate_identifiers()
}

impl CapabilityGrant {
    pub fn validate_ghost_lookup_authority(&self) -> Result<()> {
        validate_ghost_lookup(&self.actions, &self.subject, &self.constraints)
    }

    /// Validate reducer-owned authority metadata without reconstructing old
    /// Events or treating the original accepted source as current permission.
    pub fn validate_authority_shape(&self) -> Result<()> {
        self.validate_ghost_lookup_authority()?;
        for constraint in &self.constraints {
            constraint.validate_approval_actions(&self.actions)?;
        }
        if !(1..=4).contains(&self.authority_depth) || self.issuer_authority_refs.is_empty() {
            return Err(WireError::Protocol(
                "invalid capability authority depth or empty source".into(),
            ));
        }
        let root_realm = match &self.authority_root_ref {
            AuthorityRootRef::RealmRoot { realm_id, .. }
            | AuthorityRootRef::OwnedAgent { realm_id, .. } => realm_id,
        };
        if self.realm_id.as_ref() != Some(root_realm) {
            return Err(WireError::Protocol(
                "capability authority root belongs to another Realm".into(),
            ));
        }
        for reference in &self.issuer_authority_refs {
            match (reference, &self.authority_root_ref) {
                (IssuerAuthorityRef::Grant { .. }, AuthorityRootRef::RealmRoot { .. }) => {}
                (
                    IssuerAuthorityRef::RealmRoot {
                        realm_id,
                        authority_event_ref,
                        authority_generation,
                    },
                    AuthorityRootRef::RealmRoot {
                        realm_id: root_realm,
                        authority_event_ref: root_event,
                        authority_generation: root_generation,
                    },
                ) if realm_id == root_realm
                    && authority_event_ref == root_event
                    && authority_generation == root_generation => {}
                (
                    IssuerAuthorityRef::OwnedAgent {
                        realm_id,
                        controller_account_id,
                        controller_join_event_id,
                        agent_join_event_id,
                    },
                    AuthorityRootRef::OwnedAgent {
                        realm_id: root_realm,
                        controller_account_id: root_controller,
                        controller_join_event_id: root_controller_join,
                        agent_join_event_id: root_agent_join,
                    },
                ) if realm_id == root_realm
                    && controller_account_id == root_controller
                    && controller_join_event_id == root_controller_join
                    && agent_join_event_id == root_agent_join
                    && self.issuer_authority_refs.len() == 1
                    && self.authority_depth == 1 => {}
                _ => {
                    return Err(WireError::Protocol(
                        "capability source disagrees with its unique root".into(),
                    ));
                }
            }
        }
        if matches!(self.authority_root_ref, AuthorityRootRef::OwnedAgent { .. })
            && !self.constraints.iter().any(|constraint| {
                constraint.constraint_kind == GrantConstraintKind::AuthorityControl
                    && constraint.constraint_subkind.is_none()
                    && constraint.max_authority_depth == Some(0)
                    && constraint.authority_regrant_allowed == Some(false)
            })
        {
            return Err(WireError::Protocol(
                "owned Agent authority must remain terminal".into(),
            ));
        }
        Ok(())
    }

    /// Original signer of this dedicated source, independent of current
    /// membership, lifecycle effectiveness or the controller's action rights.
    pub fn owned_agent_issuer(&self) -> Option<&AccountId> {
        self.validate_authority_shape().ok()?;
        let [
            IssuerAuthorityRef::OwnedAgent {
                realm_id,
                controller_account_id,
                ..
            },
        ] = self.issuer_authority_refs.as_slice()
        else {
            return None;
        };
        (self.realm_id.as_ref() == Some(realm_id)
            && self.issuer_id.as_account_id() == Some(controller_account_id))
        .then_some(controller_account_id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedActorRole {
    Bot,
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for GrantConstraint {
    fn to_schema(
        _components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Ref::new("https://arkret.org/v1/schemas/grant-constraint.schema.json")
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for GrantConstraint {
    fn compose(
        components: &mut salvo_oapi::Components,
        _generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}
