use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletBotAuthoringRequestBasis {
    pub schema: String,
    pub purpose: AppletManagedActorPurpose,
    pub target_station_id: DidCoreId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_preview_name"
    )]
    pub display_name: Option<String>,
    #[serde(rename = "registration_event_id")]
    pub registration_event_ref: EventId,
    pub authorization_ref: GrantId,
    pub registration_epoch_evidence: AppletRegistrationEpochEvidence,
    pub package_digest: Hash,
    pub effective_scope: ScopeRef,
    pub request_id: arkret_wire::RequestId,
}

impl AppletBotAuthoringRequestBasis {
    pub const SCHEMA: &'static str = arkret_wire::SchemaId::APPLET_BOT_AUTHORING_REQUEST_BASIS_V1;
    pub fn validate(&self) -> Result<()> {
        if let Some(name) = &self.display_name {
            arkret_wire::validate_single_line_display_text(name, 256)?;
        }
        if self.schema != Self::SCHEMA
            || self.purpose != AppletManagedActorPurpose::ProvisionBot
            || self.effective_scope.as_realm_scope().is_none()
        {
            return Err(WireError::Protocol("invalid Bot authoring basis".into()));
        }
        Ok(())
    }
}

pub(super) fn deserialize_preview_name<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let name = String::deserialize(d)?;
    arkret_wire::validate_single_line_display_text(&name, 256).map_err(serde::de::Error::custom)?;
    Ok(Some(name))
}

/// Stable RFC 9421 metadata for one accepted Realm actor Device.
/// Fresh nonces belong exclusively to the transport Signature-Input.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedDeviceMetadata {
    pub actor_id: ActorId,
    pub device_id: arkret_wire::DeviceId,
    pub authorization_event_id: EventId,
    pub applet_id: AppletId,
    pub effective_scope: ScopeRef,
}

impl AppletManagedDeviceMetadata {
    pub const HEADER: &'static str = "Arkret-Managed-Device";
    pub fn validate(&self) -> Result<()> {
        self.actor_id.validate()?;
        if self
            .actor_id
            .as_realm_actor_id()
            .is_none_or(|actor| self.effective_scope.realm_id() != Some(&actor.realm_id))
        {
            return Err(WireError::Protocol(
                "managed Device metadata requires an exact Realm actor and scope".into(),
            ));
        }

        if !matches!(self.effective_scope, ScopeRef::Realm { .. }) {
            return Err(WireError::Protocol(
                "managed Device needs business scope".into(),
            ));
        }
        Ok(())
    }
    pub fn to_header_value(&self) -> Result<String> {
        self.validate()?;
        Ok(arkret_canonical::base64url_encode(
            canonical::canonical_json_bytes(self)?,
        ))
    }
    pub fn from_header_value(value: &str) -> Result<Self> {
        let bytes = arkret_canonical::base64url_decode(value)?;
        let metadata: Self = serde_json::from_slice(&bytes)?;
        metadata.validate()?;
        if canonical::canonical_json_bytes(&metadata)? != bytes
            || metadata.to_header_value()? != value
        {
            return Err(WireError::Protocol(
                "managed Device metadata is not canonical".into(),
            ));
        }
        Ok(metadata)
    }
}

impl AppletInstallResponseBody {
    pub fn validate(&self) -> Result<()> {
        arkret_wire::validate_bounded_non_typed_identifier(&self.install_handle, 256)
            .map_err(|error| WireError::Protocol(error.into()))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCapabilityGrantIntent {
    pub actions: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub constraints: arkret_canonical::OptionalField<Vec<GrantConstraint>>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallIntent {
    #[serde(deserialize_with = "install_schema")]
    pub schema: String,
    pub target_station_id: DidCoreId,
    pub install_actor_id: ActorId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub package_digest: Hash,
    pub effective_scope: ScopeRef,
    pub approval_request: AppletApprovalRequest,
    pub expected_registration_epoch: Hash,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<StreamCommitId>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub authority_ref: EventId,
    pub capability_grants: Vec<InstallCapabilityGrantIntent>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub actor_policy: Option<AppletActorPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub e2ee_policy: Option<E2eePolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub widget_policy: Option<AppletWidgetPolicy>,
}

pub(super) fn invalid_install(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

impl AppletInstallIntent {
    /// Check package, actor, scope and authority-independent grant restrictions.
    pub fn validate_for(&self, p: &AppletPackage) -> Result<()> {
        if self.schema != arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1
            || self.applet_id != p.applet_id
            || self.service_id != p.service_id
            || p.package_digest.as_ref() != Some(&self.package_digest)
            || self.package_digest != p.compute_package_digest()?
            || self.expected_registration_epoch != p.registration_epoch
            || !self
                .expected_registration_epoch
                .as_str()
                .starts_with("sha256:")
            || self.install_actor_id.as_account_id().map(|a| &a.station_id)
                != Some(&self.target_station_id)
            || !matches!(self.effective_scope, ScopeRef::Realm { .. })
            || !(1..=256).contains(&self.capability_grants.len())
            || self.approval_request.approve_actions.is_empty()
            || self
                .approval_request
                .approve_actions
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.approval_request.approve_actions.len()
            || self
                .approval_request
                .approve_actions
                .iter()
                .any(|a| a.is_empty() || !p.requested_scopes.contains(a))
        {
            return Err(invalid_install(
                "installation identity, scope, digest, epoch or approval differs",
            ));
        }
        self.normalized_grants()?;
        Ok(())
    }

    pub(super) fn normalized_grants(&self) -> Result<Vec<crate::ScopeGrant>> {
        let realm = self.effective_scope.require_realm_id()?;
        let binding = GrantConstraint::applet_authority(
            self.applet_id.clone(),
            ActorId::service(self.service_id.clone()),
            self.expected_registration_epoch.clone(),
        );

        let mut scopes = BTreeMap::new();
        for item in &self.capability_grants {
            let mut actions = item.actions.clone();
            if !(1..=64).contains(&actions.len())
                || actions.iter().any(|a| {
                    a.is_empty()
                        || a.chars().count() > 128
                        || !self.approval_request.approve_actions.contains(a)
                })
            {
                return Err(invalid_install("unapproved or empty installation action"));
            }
            actions.sort();
            actions.dedup();
            let mut authority = binding.clone();
            let mut supplied = false;
            let mut constraints = BTreeMap::new();
            for c in &item.constraints {
                c.validate_identifiers()?;
                if c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority) {
                    if !supplied {
                        authority.ghost_external_namespace = c.ghost_external_namespace.clone();
                        authority.ghost_lookup_namespaces = c.ghost_lookup_namespaces.clone();
                        authority.allowed_channel_bindings = c.allowed_channel_bindings.clone();
                    }
                    if c != &authority {
                        return Err(invalid_install("conflicting applet authority constraint"));
                    }
                    supplied = true;
                } else {
                    constraints.insert(canonical::canonical_json_bytes(c)?, c.clone());
                }
            }
            if actions
                .iter()
                .any(|action| action == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE)
                && authority.ghost_external_namespace.is_none()
            {
                return Err(invalid_install(
                    "ghost creation requires an exact external namespace",
                ));
            }
            let resolve = arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE;
            if actions.iter().any(|action| action == resolve)
                != authority.ghost_lookup_namespaces.is_some()
                || (authority.ghost_lookup_namespaces.is_some() && actions.len() != 1)
            {
                return Err(invalid_install(
                    "ghost lookup requires a dedicated action and explicit lookup namespaces",
                ));
            }
            constraints.insert(canonical::canonical_json_bytes(&authority)?, authority);
            let scope = crate::ScopeGrant {
                actions,
                realm_ids: vec![realm.clone()],
                constraints: constraints.into_values().collect(),
            };
            if scopes
                .insert(canonical::canonical_json_bytes(&scope)?, scope)
                .is_some()
            {
                return Err(invalid_install("duplicate normalized installation grant"));
            }
        }
        Ok(scopes.into_values().collect())
    }

    /// Project each grant once. The Station resolves the exact authority source at its current cut.
    pub fn project_grants(
        &self,
        package: &AppletPackage,
        authority: IssuerAuthorityRef,
    ) -> Result<(Vec<crate::ScopeGrant>, Vec<crate::PlannedEvent>)> {
        self.validate_for(package)?;
        let realm = self.effective_scope.require_realm_id()?;
        let matches = match &authority {
            IssuerAuthorityRef::RealmRoot {
                realm_id,
                authority_event_ref,
                ..
            } => realm_id == realm && authority_event_ref == &self.authority_ref,
            IssuerAuthorityRef::Grant { grant_id } => {
                grant_id == &GrantId::from_event_id(&self.authority_ref)
            }
            _ => false,
        };
        if !matches {
            return Err(invalid_install(
                "authority does not match the requested source",
            ));
        }
        let scopes = self.normalized_grants()?;
        let mut events = BTreeMap::new();
        for scope in &scopes {
            if scope
                .actions
                .iter()
                .any(|a| a == arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE)
                && !matches!(authority, IssuerAuthorityRef::Grant { .. })
            {
                return Err(invalid_install(
                    "ghost lookup requires an explicit administrator grant",
                ));
            }
            let payload = serde_json::json!({"grant":{
                "schema":arkret_wire::SchemaId::CAPABILITY_V1,"realm_id":realm,"issuer_actor_id":self.install_actor_id,
                "subject":ActorId::service(self.service_id.clone()),"resources":[arkret_wire::WireResourceSelector::realm(realm.clone())],
                "actions":scope.actions,"constraints":scope.constraints,
                "issued_at":arkret_canonical::format_timestamp_canonical(self.issued_at),
                "issuer_authority_refs":[authority]
            }});
            let grant: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(payload.clone())?;
            grant.validate_identifiers()?;
            events.insert(
                canonical::canonical_json_bytes(&payload)?,
                crate::PlannedEvent {
                    event_kind: arkret_wire::EventKind::CapabilityGrant.as_str().into(),
                    payload: serde_json::from_value(payload)?,
                    semantic_refs: None,
                },
            );
        }
        Ok((scopes, events.into_values().collect()))
    }
}

impl AppletInstallIntent {
    pub fn planned_registration(&self, p: &AppletPackage) -> Result<crate::PlannedEvent> {
        self.validate_for(p)?;
        let package = serde_json::to_value(p)?;
        let mut payload =
            serde_json::json!({"expected_commit_id":self.expected_commit_id,"manifest":{}});
        for key in [
            "applet_id",
            "service_id",
            "controller_principal_id",
            "base_url",
            "claimed_profiles",
            "protocols",
            "namespaces",
            "events_subscribed",
            "signals_subscribed",
            "rate_limited",
            "requested_scopes",
            "registration_epoch",
            "webhook_signature_policy",
            "created_at",
            "proof",
        ] {
            payload[key] = package
                .get(key)
                .ok_or_else(|| invalid_install("incomplete package registration projection"))?
                .clone();
        }
        for key in [
            "claimed_profiles",
            "limits",
            "ghost_policy",
            "delegation_policy",
            "e2ee_policy",
            "widget",
        ] {
            if let Some(value) = package.get(key) {
                payload["manifest"][key] = value.clone();
            }
        }
        Ok(crate::PlannedEvent {
            event_kind: arkret_wire::EventKind::AppletRegistration.as_str().into(),
            payload: serde_json::from_value(payload)?,
            semantic_refs: None,
        })
    }
}

impl AppletInstallAuthoringRequestBasis {
    /// Recover only the unsigned inputs. Callers still verify signatures and resolve live
    /// authority.
    pub fn install_intent(&self) -> Result<AppletInstallIntent> {
        self.validate()?;
        let registration: crate::AppletRegistrationPayload =
            serde_json::from_value(serde_json::to_value(&self.registration_event.payload)?)?;
        let mut common = None;
        let mut capability_grants = Vec::new();
        for event in &self.capability_grant_events {
            let payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate_identifiers()?;
            let g = payload.grant;
            let [source] = g.issuer_authority_refs.as_slice() else {
                return Err(invalid_install("one authority required per grant"));
            };
            let pair = (g.issued_at, source.clone());
            if common.as_ref().is_some_and(|prior| prior != &pair) {
                return Err(invalid_install(
                    "inconsistent installation authority or timestamp",
                ));
            }
            common = Some(pair);
            capability_grants.push(InstallCapabilityGrantIntent {
                actions: g.actions,
                constraints: g.constraints.into(),
            });
        }
        let (issued_at, source) =
            common.ok_or_else(|| invalid_install("installation grants required"))?;
        let authority_ref = match source {
            IssuerAuthorityRef::RealmRoot {
                authority_event_ref,
                ..
            } => authority_event_ref,
            IssuerAuthorityRef::Grant { grant_id } => {
                EventId::new(grant_id.as_str().replacen("ak:grant:", "ak:event:", 1))?
            }
            _ => return Err(invalid_install("unsupported installation authority")),
        };
        Ok(AppletInstallIntent {
            schema: arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1.to_owned(),
            target_station_id: self.target_station_id.clone(),
            install_actor_id: self.install_actor_id.clone(),
            applet_id: self.applet_id.clone(),
            service_id: self.service_id.clone(),
            package_digest: self.package_digest.clone(),
            effective_scope: self.effective_scope.clone(),
            approval_request: self.approval_request.clone(),
            expected_registration_epoch: registration.registration_epoch,
            expected_commit_id: registration.expected_commit_id,
            issued_at,
            authority_ref,
            capability_grants,
            actor_policy: self.actor_policy.clone(),
            e2ee_policy: self.e2ee_policy.clone(),
            widget_policy: self.widget_policy.clone(),
        })
    }
}

pub(super) fn install_schema<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value != arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1 {
        return Err(serde::de::Error::custom("invalid install intent schema"));
    }
    Ok(value)
}
