use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletActorResolveRequestBody {
    #[serde(deserialize_with = "deserialize_realm_actor")]
    pub actor_id: ActorId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq)]
pub struct AppletActorView {
    pub exists: bool,
    pub actor_id: Option<ActorId>,
    pub display_name: Option<String>,
    pub external_ref: Option<ExternalRef>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "AppletActorView", deny_unknown_fields)]
pub(super) struct AppletActorViewWire {
    pub exists: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_realm_actor"
    )]
    pub actor_id: Option<ActorId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub external_ref: Option<ExternalRef>,
}

pub(super) fn valid_view_origin(origin: &ExternalRef) -> bool {
    let valid = |id: &str| arkret_wire::validate_bounded_non_typed_identifier(id, 256).is_ok();
    arkret_wire::valid_ghost_protocol(&origin.protocol)
        && valid(&origin.external_id)
        && origin.external_instance_id.as_deref().is_none_or(valid)
}

impl AppletActorView {
    pub fn validate(&self) -> Result<()> {
        if self.exists != self.actor_id.is_some()
            || (!self.exists && (self.display_name.is_some() || self.external_ref.is_some()))
            || self
                .actor_id
                .as_ref()
                .is_some_and(|actor| actor.as_realm_actor_id().is_none())
            || self
                .external_ref
                .as_ref()
                .is_some_and(|origin| !valid_view_origin(origin))
        {
            return Err(WireError::Protocol(
                "invalid AppletActorView existence branch".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AppletActorView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        AppletActorViewWire::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppletActorView {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = AppletActorViewWire::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

/// Exact lookup selector; all coordinates are required and no enumeration exists.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletGhostLookupQuery {
    pub applet_id: AppletId,
    pub realm_id: RealmId,
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_instance_id: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_id: String,
}

impl AppletGhostLookupQuery {
    pub fn external_ref(&self) -> GhostExternalTuple {
        GhostExternalTuple {
            protocol: self.protocol.clone(),
            external_instance_id: self.external_instance_id.clone(),
            external_id: self.external_id.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        arkret_models_kernel::events_payloads::realm::GhostExternalNamespace {
            protocol: self.protocol.clone(),
            external_instance_id: self.external_instance_id.clone(),
        }
        .validate()?;
        arkret_wire::validate_bounded_non_typed_identifier(&self.external_id, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletGhostLookupResponseBody {
    pub exists: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub actor_id: Option<arkret_wire::GhostActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub external_ref: Option<GhostExternalTuple>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub status: Option<arkret_models_kernel::events_payloads::realm::RealmGhostStatus>,
}

impl AppletGhostLookupResponseBody {
    pub fn validate_for_query(&self, query: &AppletGhostLookupQuery) -> Result<()> {
        query.validate()?;
        if self.exists != self.status.is_some() {
            return Err(WireError::Protocol(
                "Ghost lookup hit requires status and absence forbids it".into(),
            ));
        }
        let valid = match (&self.actor_id, &self.external_ref) {
            (Some(actor), Some(external)) => {
                self.exists
                    && actor.realm_ghost_id().realm_id == query.realm_id
                    && external == &query.external_ref()
            }
            (None, None) => !self.exists,
            _ => false,
        };
        if !valid {
            return Err(WireError::Protocol(
                "third-party user lookup differs from its exact selector".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn deserialize_optional_realm_actor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ActorId>, D::Error> {
    deserialize_realm_actor(deserializer).map(Some)
}

pub(super) fn deserialize_realm_actor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<ActorId, D::Error> {
    let actor = ActorId::deserialize(deserializer)?;
    if actor.as_realm_actor_id().is_none() {
        return Err(serde::de::Error::custom(
            "Applet actor lookup requires a Realm ActorId",
        ));
    }
    Ok(actor)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq)]
pub struct AppletRealmView {
    pub exists: bool,
    pub realm_id: Option<RealmId>,
    pub title: Option<String>,
    pub external_ref: Option<ExternalRef>,
}

#[derive(Serialize, Deserialize)]
/// Wire boundary: `applet-edge-operations.schema.json#/$defs/applet_realm_view`.
#[serde(remote = "AppletRealmView", deny_unknown_fields)]
pub(super) struct AppletRealmViewWire {
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub external_ref: Option<ExternalRef>,
}

impl AppletRealmView {
    pub fn validate(&self) -> Result<()> {
        if self.exists != self.realm_id.is_some()
            || (!self.exists && (self.title.is_some() || self.external_ref.is_some()))
            || self.external_ref.as_ref().is_some_and(|origin| {
                origin.external_instance_id.is_none() || !valid_view_origin(origin)
            })
        {
            return Err(WireError::Protocol(
                "invalid AppletRealmView existence branch".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for AppletRealmView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        AppletRealmViewWire::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppletRealmView {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = AppletRealmViewWire::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
/// Wire boundary: `applet-edge-operations.schema.json#/$defs/applet_protocol_metadata`.
#[serde(deny_unknown_fields)]
pub struct AppletProtocolMetadata {
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub icon_blob_ref: Option<BlobRef>,
    pub field_definitions: BTreeMap<String, FieldDefinition>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub instances: arkret_canonical::OptionalField<Vec<ProtocolInstance>>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallPrepareRequestBody {
    pub applet_package: AppletPackage,
    pub install_intent: AppletInstallIntent,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletManagedActorPurpose {
    ProvisionBot,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallAuthoringRequestBasis {
    pub schema: String,
    pub target_station_id: DidCoreId,
    pub install_actor_id: ActorId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub package_digest: Hash,
    pub effective_scope: ScopeRef,
    pub approval_request: AppletApprovalRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_policy: Option<AppletActorPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee_policy: Option<E2eePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_policy: Option<AppletWidgetPolicy>,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub registration_event: Event,
    #[cfg_attr(
        feature = "openapi",
        salvo(schema(value_type = Vec<serde_json::Value>))
    )]
    pub capability_grant_events: Vec<Event>,
}

impl AppletInstallAuthoringRequestBasis {
    pub const SCHEMA: &'static str =
        arkret_wire::SchemaId::APPLET_INSTALL_AUTHORING_REQUEST_BASIS_V1;

    /// Validate a newly presented installation request.
    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA || self.capability_grant_events.is_empty() {
            return Err(WireError::Protocol(
                "applet install authoring request basis is invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppletInstallAuthoringRequestBasisWire {
    pub(super) schema: String,
    pub(super) target_station_id: DidCoreId,
    pub(super) install_actor_id: ActorId,
    pub(super) applet_id: AppletId,
    pub(super) service_id: DidCoreId,
    pub(super) package_digest: Hash,
    pub(super) effective_scope: ScopeRef,
    pub(super) approval_request: AppletApprovalRequest,
    pub(super) actor_policy: Option<AppletActorPolicy>,
    pub(super) e2ee_policy: Option<E2eePolicy>,
    pub(super) widget_policy: Option<AppletWidgetPolicy>,
    pub(super) registration_event: Event,
    pub(super) capability_grant_events: Vec<Event>,
}

impl<'de> Deserialize<'de> for AppletInstallAuthoringRequestBasis {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = AppletInstallAuthoringRequestBasisWire::deserialize(deserializer)?;
        let evidence = wire
            .registration_event
            .payload
            .get("manifest")
            .and_then(serde_json::Value::as_object)
            .and_then(|manifest| manifest.get("registration_epoch_evidence"))
            .cloned()
            .ok_or_else(|| {
                serde::de::Error::missing_field(
                    "registration_event.payload.manifest.registration_epoch_evidence",
                )
            })?;
        serde_json::from_value::<AppletRegistrationEpochEvidence>(evidence)
            .map_err(serde::de::Error::custom)?;
        if wire.capability_grant_events.is_empty() {
            return Err(serde::de::Error::custom(
                "capability_grant_events must not be empty",
            ));
        }
        let basis = Self {
            schema: wire.schema,
            target_station_id: wire.target_station_id,
            install_actor_id: wire.install_actor_id,
            applet_id: wire.applet_id,
            service_id: wire.service_id,
            package_digest: wire.package_digest,
            effective_scope: wire.effective_scope,
            approval_request: wire.approval_request,
            actor_policy: wire.actor_policy,
            e2ee_policy: wire.e2ee_policy,
            widget_policy: wire.widget_policy,
            registration_event: wire.registration_event,
            capability_grant_events: wire.capability_grant_events,
        };
        basis.validate().map_err(serde::de::Error::custom)?;
        Ok(basis)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppletManagedActorAuthoringBasis {
    ProvisionBot(Box<AppletBotAuthoringRequestBasis>),
}

impl AppletManagedActorAuthoringBasis {
    pub fn purpose(&self) -> AppletManagedActorPurpose {
        match self {
            Self::ProvisionBot(_) => AppletManagedActorPurpose::ProvisionBot,
        }
    }
    pub fn target_station_id(&self) -> &DidCoreId {
        match self {
            Self::ProvisionBot(v) => &v.target_station_id,
        }
    }
    pub fn service_id(&self) -> &DidCoreId {
        match self {
            Self::ProvisionBot(v) => &v.service_id,
        }
    }
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ProvisionBot(v) => v.validate(),
        }
    }
    pub fn bot(&self) -> Option<&AppletBotAuthoringRequestBasis> {
        match self {
            Self::ProvisionBot(v) => Some(v),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorProof {
    pub verification_method: DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub audience_id: DidCoreId,
    pub signature: String,
}

/// Core id of the DID that controls `method`.
///
/// An authoring request names its governance Station by core id alone, so the
/// only thing tying the proof to that Station on the wire is the controller of
/// the verification method. A consumer recomputes it here rather than trusting
/// a second copy of the identity travelling beside it.
pub(crate) fn verification_method_controller(method: &DidUrl) -> Result<DidCoreId> {
    let controller = method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol(
                "Applet authoring request verification_method has no fragment".to_owned(),
            )
        })?;
    arkret_wire::project_did_to_core_id(&Did::new(controller.to_owned())?).map_err(Into::into)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthoringRequest {
    pub schema: String,
    pub purpose: AppletManagedActorPurpose,
    pub basis: AppletManagedActorAuthoringBasis,
    /// Current governance Station service identity for the target Realm.
    ///
    /// The Station signs the resulting StreamCommit after revalidating this
    /// request at the stream head, so the request binds the identity and
    /// nothing else: a frozen generation or signer set here would be a second,
    /// staler answer to a question the commit re-asks.
    pub governance_station_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub proof: AppletManagedActorProof,
}

impl AppletManagedActorAuthoringRequest {
    pub const SCHEMA: &'static str =
        arkret_wire::SchemaId::APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_V1;
    pub const PROOF_CONTEXT: &'static str =
        arkret_wire::DomainSeparationId::APPLET_MANAGED_ACTOR_AUTHORING_REQUEST_PROOF_V1;

    pub fn unsigned_payload_value(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": self.schema,
            "purpose": self.purpose,
            "basis": self.basis,
            "governance_station_id": self.governance_station_id,
            "issued_at": arkret_canonical::format_timestamp_canonical(self.issued_at),
            "expires_at": arkret_canonical::format_timestamp_canonical(self.expires_at),
        })
    }

    pub fn payload_digest(&self) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(&self.unsigned_payload_value())?).map_err(Into::into)
    }

    pub fn canonical_digest(&self) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }

    pub fn proof_binding_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Self::PROOF_CONTEXT.as_bytes().to_vec();
        bytes.push(b'\n');
        bytes.extend(canonical::canonical_json_bytes(&serde_json::json!({
            "context": Self::PROOF_CONTEXT,
            "payload_digest": self.payload_digest()?,
            "verification_method": self.proof.verification_method,
            "created_at": arkret_canonical::format_timestamp_canonical(self.proof.created_at),
            "audience_id": self.proof.audience_id,
        }))?);
        Ok(bytes)
    }

    pub fn validate_bindings(&self) -> Result<()> {
        self.basis.validate()?;
        if self.schema != Self::SCHEMA
            || self.purpose != self.basis.purpose()
            || &self.proof.audience_id != self.basis.service_id()
            || verification_method_controller(&self.proof.verification_method)?
                != self.governance_station_id
            || self.governance_station_id != *self.basis.target_station_id()
            || self.issued_at >= self.expires_at
            || self.expires_at - self.issued_at > jiff::SignedDuration::from_mins(5)
            || self.proof.created_at >= self.expires_at
            || self.proof.created_at != self.issued_at
            || !arkret_canonical::base64url_decode(&self.proof.signature)
                .is_ok_and(|sig| sig.len() == 64)
        {
            return Err(WireError::Protocol(
                "applet managed actor authoring request binding mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn sign_bot<S: PayloadSigner + ?Sized>(
        basis: AppletBotAuthoringRequestBasis,
        governance_station_id: DidCoreId,
        issued_at: Timestamp,
        expires_at: Timestamp,
        signer: &S,
    ) -> Result<Self> {
        basis.validate()?;
        if governance_station_id != basis.target_station_id
            || verification_method_controller(signer.verification_method_id())?
                != governance_station_id
            || arkret_wire::project_did_to_core_id(signer.signer_did())? != governance_station_id
        {
            return Err(WireError::Protocol(
                "governance Station does not match the install authoring signer".to_owned(),
            ));
        }
        let issued_at = arkret_canonical::canonical::normalize_timestamp_canonical(issued_at);
        let expires_at = arkret_canonical::canonical::normalize_timestamp_canonical(expires_at);
        let audience = basis.service_id.clone();
        let mut request = Self {
            schema: Self::SCHEMA.to_owned(),
            purpose: AppletManagedActorPurpose::ProvisionBot,
            basis: AppletManagedActorAuthoringBasis::ProvisionBot(Box::new(basis)),
            governance_station_id,
            issued_at,
            expires_at,
            proof: AppletManagedActorProof {
                verification_method: signer.verification_method_id().clone(),
                created_at: issued_at,
                audience_id: audience,
                signature: String::new(),
            },
        };
        request.proof.signature =
            arkret_canonical::base64url_encode(signer.sign_raw(&request.proof_binding_bytes()?)?);
        request.validate_bindings()?;
        Ok(request)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallPrepareResponseBody {
    pub plan: crate::AppletInstallPlan,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthorRequestBody {
    pub authoring_request: AppletManagedActorAuthoringRequest,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletManagedActorAuthorResponseBody {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub create_event: Event,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletInstallRequestBody {
    pub applet_package: AppletPackage,
    pub authoring_request_basis: AppletInstallAuthoringRequestBasis,
    pub plan_digest: Hash,
}

impl AppletInstallRequestBody {
    pub fn applet_package(&self) -> &AppletPackage {
        &self.applet_package
    }

    /// The existing installation originals that record explicit MLS consent.
    /// This checks declarations only. Acceptance must independently verify the
    /// admin, original Event proofs, exact grants and current Realm Policy.
    pub fn e2ee_join_authorization_refs(&self) -> Result<Vec<EventId>> {
        let package = &self.applet_package;
        if package.e2ee_policy.mls_join_requested != Some(true) {
            return Ok(Vec::new());
        }
        let basis = &self.authoring_request_basis;
        basis.validate()?;
        if !package.e2ee_policy.enabled
            || !package
                .claimed_profiles
                .iter()
                .any(|profile| profile == arkret_wire::ProfileId::APPLET_E2EE_JOIN_V1)
            || !basis.approval_request.e2ee_join_allowed
            || basis.e2ee_policy.as_ref().and_then(|p| p.mls_join_allowed) != Some(true)
        {
            return Err(WireError::Protocol(
                "applet_e2ee_join_unauthorized: explicit installation MLS consent is absent"
                    .to_owned(),
            ));
        }
        let mut refs = vec![basis.registration_event.event_id.clone()];
        refs.extend(
            basis
                .capability_grant_events
                .iter()
                .map(|event| event.event_id.clone()),
        );
        if refs.iter().collect::<std::collections::BTreeSet<_>>().len() != refs.len() {
            return Err(WireError::Protocol(
                "applet_e2ee_join_unauthorized: installation originals are not unique".to_owned(),
            ));
        }
        Ok(refs)
    }
}
