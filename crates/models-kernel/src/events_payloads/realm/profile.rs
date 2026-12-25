use super::*;

/// Complete value of the Realm display-profile singleton cell.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmProfile {
    pub schema: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
}

impl RealmProfile {
    pub fn new(title: impl Into<String>) -> Result<Self> {
        let title = title.into();
        if title.is_empty() {
            return Err(WireError::Protocol(
                "realm profile title must not be empty (schema_violation)".to_owned(),
            ));
        }
        Ok(Self {
            schema: SchemaId::REALM_PROFILE_V1.to_owned(),
            title,
            summary: None,
            avatar_blob_ref: None,
        })
    }

    pub fn to_value(&self) -> Result<Value> {
        if self.schema != SchemaId::REALM_PROFILE_V1 || self.title.is_empty() {
            return Err(WireError::Protocol(
                "schema_violation: invalid Realm profile".to_owned(),
            ));
        }
        serde_json::to_value(self)
            .map_err(|error| WireError::Protocol(format!("Realm profile serialize: {error}")))
    }
}

/// Guarded event payload for `ak.realm.profile`
/// (`event-payload.schema.json#/$defs/realm_profile_payload`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmProfilePayload {
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<StreamCommitId>,
    pub profile: RealmProfile,
}

impl RealmProfilePayload {
    pub fn new(expected_commit_id: Option<StreamCommitId>, profile: RealmProfile) -> Self {
        Self {
            expected_commit_id,
            profile,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.profile.schema != SchemaId::REALM_PROFILE_V1 || self.profile.title.is_empty() {
            return Err(WireError::Protocol(
                "schema_violation: invalid Realm profile".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self).map_err(|error| {
            WireError::Protocol(format!("Realm profile payload serialize: {error}"))
        })
    }
}

// `ak.realm.lifecycle.set` and `ak.realm.tombstone` are the only Realm terminal/archive lifecycle
// payloads in v1.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RealmOrganizationStatus {
    Active,
    Revoked,
}

/// `control_scopes[]` item enum for [`RealmOrganizationPayload`]. A scope is an
/// endorsement boundary only; actual Realm control still requires the matching
/// Realm policy, governance-Station authority, capability or service-binding
/// Event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RealmOrganizationControlScope {
    OfficialBadge,
    RealmAdmin,
    RealmAuthority,
    ModerationPolicy,
    RetentionPolicy,
    DirectoryListing,
    PlaintextVisibleService,
}

/// `authorization.issuer_role` enum for [`RealmOrganizationAuthorization`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RealmOrganizationIssuerRole {
    Organization,
    GovernanceService,
    AccountAuthority,
    ThresholdQuorum,
}

impl RealmOrganizationIssuerRole {
    /// Roles whose statement MUST carry a `delegation_ref` resolving to a live
    /// organization DID delegation (governance_service / account_authority).
    pub fn requires_delegation_ref(self) -> bool {
        matches!(self, Self::GovernanceService | Self::AccountAuthority)
    }
}

impl RealmOrganizationPayload {
    /// `true` when the statement asserts the relationship (not a revocation).
    pub fn is_active_status(&self) -> bool {
        matches!(self.status, RealmOrganizationStatus::Active)
    }

    /// `true` when `not_before` is set and lies strictly after `now` (the
    /// statement is not yet within its validity window).
    pub fn is_not_yet_valid(&self, now: Timestamp) -> bool {
        self.not_before.is_some_and(|nbf| now < nbf)
    }

    /// `true` when `expires_at` is set and lies at or before `now`.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    /// `true` when the statement is an `active` relationship currently inside
    /// its validity window (`not_before <= now < expires_at`).
    pub fn is_effective_active(&self, now: Timestamp) -> bool {
        self.is_active_status() && !self.is_not_yet_valid(now) && !self.is_expired(now)
    }
}

// `realm_tombstone_payload` uses `models::operation_payloads::RealmTombstonePayload`.

// `relation_create_payload` uses `models::operation_payloads::RelationCreatePayload`.

/// Transcript discriminator for the bytes an organization-side proof signs over.
pub const ORGANIZATION_STATEMENT_TRANSCRIPT_KIND: &str =
    DomainSeparationId::REALM_ORGANIZATION_STATEMENT_V1;

/// Canonical transcript the organization-side proof signs over. Every statement
/// field except `authorization.proof` (the signature itself) and the redundant
/// `signed_at` is included, so a verifier can rebuild the exact bytes from the
/// wire statement. Optional fields are omitted when absent so the bytes are
/// stable.
#[derive(Debug, Serialize)]
pub(super) struct OrganizationStatementTranscript<'a> {
    pub(super) kind: &'a str,
    pub(super) statement_handle: &'a str,
    pub(super) realm_id: &'a RealmId,
    pub(super) organization_id: &'a DidCoreId,
    pub(super) relationship: &'a RealmOrganizationRelationship,
    pub(super) status: &'a RealmOrganizationStatus,
    pub(super) control_scopes: &'a [RealmOrganizationControlScope],
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    pub(super) issued_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp"
    )]
    pub(super) not_before: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp"
    )]
    pub(super) expires_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) supersedes_statement_handle: Option<&'a String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) revokes_statement_handle: Option<&'a String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) stream_commit_ref: Option<&'a StreamCommitId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) organization_policy_ref: Option<&'a ObjectRef>,
    pub(super) issuer: &'a DidCoreId,
    pub(super) issuer_role: &'a RealmOrganizationIssuerRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) delegation_ref: Option<&'a ObjectRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) executed_by: Option<&'a ActorId>,
}

impl RealmOrganizationPayload {
    pub fn validate(&self) -> Result<()> {
        for statement_handle in std::iter::once(self.statement_handle.as_str())
            .chain(self.supersedes_statement_handle.as_deref())
            .chain(self.revokes_statement_handle.as_deref())
        {
            validate_bounded_non_typed_identifier(statement_handle, 256)
                .map_err(|reason| WireError::Protocol(reason.into()))?;
        }
        Ok(())
    }
}

/// Canonical bytes the organization-side `authorization.proof` signs over.
///
/// Both the issuing side (coauth) and the verifying side (coland) MUST derive
/// the signing input from this one function so the bytes are byte-identical.
/// The transcript binds every semantic field of the statement except the proof
/// itself, so a detached signature over these bytes authenticates the whole
/// statement. The signing key MUST be a verification method in the
/// `organization_id` DID document (`authorization.verification_method`); the
/// verifier resolves that document and checks the signature.
pub fn realm_organization_statement_signing_bytes(
    realm_id: &RealmId,
    payload: &RealmOrganizationPayload,
) -> Result<Vec<u8>> {
    payload.validate()?;
    let authorization = &payload.authorization;
    let transcript = OrganizationStatementTranscript {
        kind: ORGANIZATION_STATEMENT_TRANSCRIPT_KIND,
        statement_handle: &payload.statement_handle,
        realm_id,
        organization_id: &payload.organization_id,
        relationship: &payload.relationship,
        status: &payload.status,
        control_scopes: &payload.control_scopes,
        issued_at: payload.issued_at,
        not_before: payload.not_before,
        expires_at: payload.expires_at,
        supersedes_statement_handle: payload.supersedes_statement_handle.as_ref(),
        revokes_statement_handle: payload.revokes_statement_handle.as_ref(),
        stream_commit_ref: payload.stream_commit_ref.as_ref(),
        organization_policy_ref: payload.organization_policy_ref.as_ref(),
        issuer: &authorization.issuer_id,
        issuer_role: &authorization.issuer_role,
        delegation_ref: authorization.delegation_ref.as_ref(),
        executed_by: authorization.executed_by.as_ref(),
    };
    Ok(canonical::canonical_json_bytes(&transcript)?)
}

/// Deployment roles supported by one Realm media service.
///
/// Mirrors the closed `modes[]` enum of
/// `event-payload.schema.json#/$defs/realm_media_service_payload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmMediaServiceMode {
    Turn,
    Sfu,
    Mcu,
}

/// Call topologies a Realm media service may default to or allow.
///
/// Mirrors the closed `default_call_mode` / `allowed_call_modes[]` enum of
/// `event-payload.schema.json#/$defs/realm_media_service_payload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmMediaCallMode {
    P2p,
    Sfu,
    Mcu,
}

/// One backend focus of the Realm media service descriptor.
///
/// `focus_kind` is the closed backend registry ([`MediaBackendKind`]); an
/// unknown label fails to deserialize instead of surviving as a catch-all, so a
/// receiver fails closed with
/// [`ReasonCode::UNKNOWN_FOCUS_TYPE`](arkret_wire::ReasonCode::UNKNOWN_FOCUS_TYPE)
/// rather than handing `backend_token` to an arbitrary SDK. `token_endpoint`
/// and `connect_url` are required because a focus a client can neither exchange
/// a token at nor connect to is not a usable focus. See
/// `crypto-media/media-service-binding.md` section 2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `event-payload.schema.json#/$defs/media_service_focus`.
pub struct MediaServiceFocus {
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub focus_handle: NonEmptyString,
    pub focus_kind: MediaBackendKind,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub region: Option<NonEmptyString>,
    pub token_endpoint: String,
    pub connect_url: String,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub capabilities: arkret_canonical::OptionalField<Vec<NonEmptyString>>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub health_url: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub cascade_group: Option<NonEmptyString>,
}

impl MediaServiceFocus {
    /// Enforces the profile constraints the derived `Deserialize` cannot carry:
    /// the `non_typed_identifier_floor` on `focus_handle` and the URL scheme
    /// patterns on the three endpoint fields.
    pub fn validate(&self) -> Result<()> {
        if validate_bounded_non_typed_identifier(self.focus_handle.as_str(), 256).is_err() {
            return media_schema_violation(
                "media service focus_handle must not use the ak: namespace",
            );
        }
        if !is_url_with_scheme(&self.token_endpoint, "https://") {
            return media_schema_violation("media service token_endpoint must be an https URL");
        }
        if !is_url_with_allowed_schemes(&self.connect_url, &["https://", "wss://"]) {
            return media_schema_violation("media service connect_url must be an https or wss URL");
        }
        if self
            .health_url
            .as_deref()
            .is_some_and(|url| !is_url_with_scheme(url, "https://"))
        {
            return media_schema_violation("media service health_url must be an https URL");
        }
        if contains_duplicate(&self.capabilities) {
            return media_schema_violation("media service focus capabilities must be unique");
        }
        Ok(())
    }
}

/// Closed media service descriptor carried under
/// [`RealmMediaServiceValue`].
///
/// The descriptor is the trust root for media token issuance, so it is closed
/// on purpose: issuer configuration (signing key ids, audiences, TTLs, backend
/// credentials) is deployment configuration of the service named by
/// `foci[].token_endpoint` and MUST NOT be carried here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `event-payload.schema.json#/$defs/realm_media_service_payload` `value`.
pub struct RealmMediaServiceValue {
    pub service_id: DidCoreId,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub modes: Option<Vec<RealmMediaServiceMode>>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub ice_configuration_url: Option<String>,
    pub foci: Vec<MediaServiceFocus>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_call_mode: Option<RealmMediaCallMode>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub allowed_call_modes: Option<Vec<RealmMediaCallMode>>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub recording_supported: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_optional"
    )]
    pub transcription_supported: Option<bool>,
}

impl RealmMediaServiceValue {
    /// A descriptor with a single flat endpoint, or with no foci at all, fails
    /// closed with [`ReasonCode::MEDIA_SERVICE_FOCI_REQUIRED`]; the realtime
    /// path MUST NOT normalize or infer one.
    pub fn validate(&self) -> Result<()> {
        if self
            .modes
            .as_ref()
            .is_some_and(|modes| modes.is_empty() || contains_duplicate(modes))
        {
            return media_schema_violation("media service modes must be non-empty and unique");
        }
        if self
            .ice_configuration_url
            .as_deref()
            .is_some_and(|url| !is_url_with_scheme(url, "https://"))
        {
            return media_schema_violation(
                "media service ice_configuration_url must be an https URL",
            );
        }
        if self.foci.is_empty() || contains_duplicate(&self.foci) {
            return Err(WireError::Protocol(format!(
                "{}: media service foci must be non-empty and unique",
                ReasonCode::MEDIA_SERVICE_FOCI_REQUIRED
            )));
        }
        for focus in &self.foci {
            focus.validate()?;
        }
        if self
            .allowed_call_modes
            .as_ref()
            .is_some_and(|modes| modes.is_empty() || contains_duplicate(modes))
        {
            return media_schema_violation(
                "media service allowed_call_modes must be non-empty and unique",
            );
        }
        Ok(())
    }
}

/// `realm_settings.media_service` payload.
pub(super) fn media_schema_violation<T>(message: &str) -> Result<T> {
    Err(WireError::Protocol(format!("schema_violation: {message}")))
}

pub(super) fn contains_duplicate<T: PartialEq>(values: &[T]) -> bool {
    values
        .iter()
        .enumerate()
        .any(|(index, value)| values[..index].contains(value))
}

pub(super) fn is_url_with_allowed_schemes(value: &str, schemes: &[&str]) -> bool {
    schemes
        .iter()
        .any(|scheme| is_url_with_scheme(value, scheme))
}

pub(super) fn is_url_with_scheme(value: &str, scheme: &str) -> bool {
    value
        .strip_prefix(scheme)
        .is_some_and(|rest| !rest.is_empty() && !rest.chars().any(char::is_whitespace))
}

/// Exact external identity namespace of an authorized Bridge installation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct GhostExternalNamespace {
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_instance_id: String,
}

impl GhostExternalNamespace {
    pub fn validate(&self) -> Result<()> {
        if !valid_ghost_protocol(&self.protocol) {
            return Err(WireError::Protocol(
                "invalid Ghost external protocol".into(),
            ));
        }
        validate_bounded_non_typed_identifier(&self.external_instance_id, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))
    }

    pub fn contains(&self, external_ref: &GhostExternalRef) -> bool {
        self.protocol == external_ref.protocol
            && self.external_instance_id == external_ref.external_instance_id
    }
}

/// Closed user-level external bridge identity tuple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhostExternalRef {
    #[serde(with = "arkret_wire::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_instance_id: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub external_user_id: String,
}

/// Single-value lifecycle status for a Ghost Actor (`retired` is irreversible).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmGhostStatus {
    Active,
    Paused,
    Retired,
}

/// Payload for `ak.realm.ghost.create`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGhostCreatePayload {
    pub applet_id: AppletId,
    pub authorization_ref: GrantId,
    pub external_ref: GhostExternalRef,
    #[serde(deserialize_with = "deserialize_ghost_display_name")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
}

impl RealmGhostCreatePayload {
    pub fn validate(&self) -> Result<()> {
        GhostExternalNamespace {
            protocol: self.external_ref.protocol.clone(),
            external_instance_id: self.external_ref.external_instance_id.clone(),
        }
        .validate()?;
        validate_bounded_non_typed_identifier(&self.external_ref.external_user_id, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))?;
        validate_single_line_display_text(&self.display_name, 256)
    }
}

pub(super) fn deserialize_ghost_display_name<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let name = String::deserialize(d)?;
    validate_single_line_display_text(&name, 256).map_err(serde::de::Error::custom)?;
    Ok(name)
}

/// Authoritative current state initialized by a Ghost creation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGhostStatusValue {
    pub realm_ghost_id: RealmGhostId,
    pub status: RealmGhostStatus,
    pub external_ref: GhostExternalRef,
    #[serde(deserialize_with = "deserialize_ghost_display_name")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
}

/// Payload for `ak.realm.ghost.profile.update`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGhostProfileUpdatePayload {
    pub realm_ghost_id: RealmGhostId,
    pub expected_commit_id: StreamCommitId,
    #[serde(deserialize_with = "deserialize_ghost_display_name")]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_blob_ref: Option<Option<BlobRef>>,
}

/// Payload for `ak.realm.ghost.status.set`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmGhostStatusSetPayload {
    pub realm_ghost_id: RealmGhostId,
    pub expected_commit_id: StreamCommitId,
    pub status: RealmGhostStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
}
