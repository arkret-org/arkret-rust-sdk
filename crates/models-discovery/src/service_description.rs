use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use arkret_canonical::Timestamp;
use arkret_wire::{Did, DidCoreId, ProfileId, SchemaId, *};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryResourceKind {
    Realm,
}

impl DirectoryResourceKind {
    pub const ALL: [Self; 1] = [Self::Realm];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Realm => "realm",
        }
    }
}

impl FromStr for DirectoryResourceKind {
    type Err = DirectoryResourceKindParseError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value)
            .ok_or(DirectoryResourceKindParseError)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryResourceKindParseError;

impl fmt::Display for DirectoryResourceKindParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown directory resource_kind value")
    }
}

impl std::error::Error for DirectoryResourceKindParseError {}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "read_limit::<_, 1, 9007199254740991>",
        serialize_with = "write_limit::<_, 1, 9007199254740991>"
    )]
    pub blob_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "read_limit::<_, 3600000, 9007199254740991>",
        serialize_with = "write_limit::<_, 3600000, 9007199254740991>"
    )]
    pub unreferenced_blob_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "read_limit::<_, 3600000, 9007199254740991>",
        serialize_with = "write_limit::<_, 3600000, 9007199254740991>"
    )]
    pub resumable_upload_incomplete_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "read_limit::<_, 1, 9007199254740991>",
        serialize_with = "write_limit::<_, 1, 9007199254740991>"
    )]
    pub resumable_upload_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "read_limit::<_, 1, 9007199254740991>",
        serialize_with = "write_limit::<_, 1, 9007199254740991>"
    )]
    pub resumable_upload_min_chunk_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        deserialize_with = "read_limit::<_, 20000, 120000>",
        serialize_with = "write_limit::<_, 20000, 120000>"
    )]
    pub signal_session_max_ttl_ms: Option<u64>,
}

impl ServerLimits {
    #[must_use]
    pub fn has_limit(&self, name: &str) -> bool {
        match name {
            "blob_max_bytes" => self.blob_max_bytes.is_some(),
            "unreferenced_blob_ttl_ms" => self.unreferenced_blob_ttl_ms.is_some(),
            "resumable_upload_incomplete_ttl_ms" => {
                self.resumable_upload_incomplete_ttl_ms.is_some()
            }
            "resumable_upload_max_bytes" => self.resumable_upload_max_bytes.is_some(),
            "resumable_upload_min_chunk_bytes" => self.resumable_upload_min_chunk_bytes.is_some(),
            "signal_session_max_ttl_ms" => self.signal_session_max_ttl_ms.is_some(),
            _ => false,
        }
    }
}
fn read_limit<'de, D: serde::Deserializer<'de>, const MIN: u64, const MAX: u64>(
    d: D,
) -> std::result::Result<Option<u64>, D::Error> {
    let value = u64::deserialize(d)?;
    if !(MIN..=MAX).contains(&value) {
        return Err(serde::de::Error::custom(
            "server limit outside registered range",
        ));
    }
    Ok(Some(value))
}

fn write_limit<S: serde::Serializer, const MIN: u64, const MAX: u64>(
    value: &Option<u64>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    let value = value
        .filter(|v| (MIN..=MAX).contains(v))
        .ok_or_else(|| serde::ser::Error::custom("server limit outside registered range"))?;
    s.serialize_u64(value)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TusVersion {
    #[serde(rename = "1.0.0")]
    V1_0_0,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TusExtension {
    Creation,
    CreationWithUpload,
    Checksum,
    Expiration,
    Termination,
}

/// Closed transport endpoint union. Operation membership is intentionally
/// absent and comes from the bootstrap binding and registered bundles.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransportBinding {
    HttpJson {
        base_url: String,
        extension_profile_required: (),
    },
    Tus {
        base_url: String,
        extension_profile_required: (),
        tus_version: Vec<TusVersion>,
        tus_extensions: Vec<TusExtension>,
    },
    /// `kind = websocket` fixes the binding profile, the `arkret.v1`
    /// subprotocol and `challenge_dpop_session_v1` authentication through the
    /// binding-kind registry and the profile itself, so the descriptor carries
    /// only the connection coordinates and transport limits.
    Websocket {
        base_url: String,
        max_frame_bytes: u32,
        max_channel_count: u32,
    },
}

impl TransportBinding {
    pub fn http_json(base_url: impl Into<String>) -> Self {
        Self::HttpJson {
            base_url: base_url.into(),
            extension_profile_required: (),
        }
    }

    pub fn tus(base_url: impl Into<String>, tus_extensions: Vec<TusExtension>) -> Self {
        Self::Tus {
            base_url: base_url.into(),
            extension_profile_required: (),
            tus_version: vec![TusVersion::V1_0_0],
            tus_extensions,
        }
    }

    pub fn websocket(
        base_url: impl Into<String>,
        max_frame_bytes: u32,
        max_channel_count: u32,
    ) -> Self {
        Self::Websocket {
            base_url: base_url.into(),
            max_frame_bytes,
            max_channel_count,
        }
    }

    pub const fn kind(&self) -> BindingKind {
        match self {
            Self::HttpJson { .. } => BindingKind::HttpJson,
            Self::Tus { .. } => BindingKind::Tus,
            Self::Websocket { .. } => BindingKind::Websocket,
        }
    }

    pub fn base_url(&self) -> &str {
        match self {
            Self::HttpJson { base_url, .. }
            | Self::Tus { base_url, .. }
            | Self::Websocket { base_url, .. } => base_url,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let parsed = url::Url::parse(self.base_url())
            .map_err(|error| WireError::Protocol(format!("invalid transport base_url: {error}")))?;
        if parsed.cannot_be_a_base() || parsed.host_str().is_none() {
            return Err(WireError::Protocol(
                "transport base_url must be an absolute hierarchical URI".to_owned(),
            ));
        }
        match self {
            Self::HttpJson { .. } => Ok(()),
            Self::Tus {
                tus_version,
                tus_extensions,
                ..
            } => {
                if tus_version != &[TusVersion::V1_0_0]
                    || tus_extensions.is_empty()
                    || tus_extensions
                        .iter()
                        .enumerate()
                        .any(|(index, item)| tus_extensions[..index].contains(item))
                {
                    return Err(WireError::Protocol(
                        "tus transport requires version 1.0.0 and unique non-empty extensions"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            Self::Websocket { .. } => crate::websocket_binding::validate_websocket_transport(self),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteIntroductionKind {
    LocatorRef,
    ConsentGrant,
    SharedRealm,
    HandleClaim,
    SameStation,
    ExplicitAddress,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteMaxBehavior {
    Drop,
    Quarantine,
    Notify,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteAddressing {
    pub supported_introduction_kinds: Vec<InviteIntroductionKind>,
    pub handle_claim_max_behavior: InviteMaxBehavior,
    pub explicit_address_max_behavior: InviteMaxBehavior,
}

pub use arkret_wire::ServiceProtocolVersion;

/// Canonical service description defined by `service-describe.schema.json`.
/// Receivers reject responses missing required fields with `schema_violation`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceDescribe {
    pub service_id: DidCoreId,
    pub service_resolution: arkret_models_identity::ResolutionCommitment,
    /// Required trust domain. Receivers MUST refuse to
    /// register a peer whose `trust_domain` disagrees with the
    /// expected deployment scope.
    pub trust_domain: TrustDomainId,
    #[serde(with = "described_service")]
    pub service_kind: ServiceKind,
    pub protocol_version: ServiceProtocolVersion,
    /// Profiles the service
    /// declares conformance to. Empty array is valid; missing is not.
    pub supported_profiles: Vec<String>,
    /// Profile-specific carrier declarations keyed by profile id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_bindings: BTreeMap<String, ProfileBinding>,
    pub supported_features: Vec<String>,
    /// Exact IANA TZDB releases this service can execute for Calendar
    /// schedules. Required whenever a Calendar profile is claimed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calendar_tzdb_versions: Vec<String>,
    pub authentication_metadata: AuthenticationMetadata,
    pub limits: ServerLimits,
    /// Plaintext visibility advertisement. Receivers MUST
    /// treat a missing value as `untrusted` (fail-closed for the
    /// mention-redirect / late-recovery paths). Wire shape per
    /// `service-describe.schema.json#plaintext_visibility`.
    pub plaintext_visibility: PlaintextVisibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "openapi",
        salvo(schema(value_type = Option<serde_json::Value>))
    )]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub receive_policy_constraints: Option<ReceivePolicyConstraints>,
    /// Required closed inline rate-limit policy. Wire shape per
    /// `service-describe.schema.json#/properties/rate_limit_policy`.
    pub rate_limit_policy: RateLimitPolicy,
    /// R3.4 — coarse outbound network policy for SSRF-sensitive service
    /// calls such as DID resolution, federation, media fetch, snapshots,
    /// webhooks, applets, agents, directory and push.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub egress_network_policy: Option<EgressNetworkPolicy>,
    /// Directory-service overlay: resource classes indexed by
    /// `ak.find.directory.read.describe.v1`. Required when
    /// `service_kind == "directory_service"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_kinds: Vec<DirectoryResourceKind>,
    /// Profiles a third party has verified the service
    /// against. MUST be empty when `development_mode == true`. Wire
    /// shape per
    /// `service-describe.schema.json#/properties/verified_profiles`.
    pub verified_profiles: Vec<VerifiedProfileEntry>,
    /// External-interop surfaces this service
    /// exposes outside its claimed v1 conformance (e.g. MIMI/Matrix
    /// passthrough). Wire shape per
    /// `service-describe.schema.json#/properties/interop_surfaces`.
    pub interop_surfaces: Vec<InteropSurfaceEntry>,
    /// When `true` the service is in development
    /// mode; receivers MUST refuse to advertise `verified_profiles`
    /// and SHOULD warn on connection.
    #[serde(rename = "development_only")]
    pub development_mode: bool,
    /// Canonical-sorted registered bundles fully implemented by this role
    /// endpoint. Unknown or partial bundles are rejected.
    pub supported_operation_bundles: Vec<String>,
    /// Transport endpoints in descending server preference.
    pub transport_bindings: Vec<TransportBinding>,
    /// Registered invite-addressing negotiation. Required exactly when the
    /// corresponding feature is advertised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub invite_addressing: Option<InviteAddressing>,
    /// Vendor extensions permitted by the service-describe schema. Keys must
    /// use the reserved `x_<vendor>_*` namespace and are serialized at the
    /// top level.
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extensions: XExtensionMap,
}

impl ServiceDescribe {
    /// Confirm the exact route after independent DID-method verification.
    pub fn validate_route_projection(&self, route: &ServiceResolutionProjection) -> Result<()> {
        self.validate()?;
        if self.protocol_version.as_str() != PROTOCOL_VERSION
            || self.service_id != route.service_id
            || self.service_kind.as_str() != route.service_kind
            || self.service_resolution.did != route.did
            || self.service_resolution.method_history_head != route.method_history_head
            || self.service_resolution.version_id != route.version_id
        {
            return Err(WireError::Protocol(
                "ServiceDescribe differs from the verified DID state".to_owned(),
            ));
        }
        let bases: Vec<_> = self
            .transport_bindings
            .iter()
            .filter_map(|binding| match binding {
                TransportBinding::HttpJson { base_url, .. } => Some(base_url.as_str()),
                _ => None,
            })
            .collect();
        if bases != [route.base_url.as_str()] {
            return Err(WireError::Protocol(
                "ServiceDescribe must confirm exactly one verified HTTP endpoint".to_owned(),
            ));
        }
        Ok(())
    }

    pub const SCHEMA: &'static str = SchemaId::SERVICE_DESCRIBE_V1;

    /// Build a complete development-mode description for a service surface.
    pub fn development(
        did: Did,
        trust_domain: TrustDomainId,
        service_kind: ServiceKind,
        supported_operation_bundles: Vec<String>,
        transport_bindings: Vec<TransportBinding>,
    ) -> Self {
        let service_id = project_did_to_core_id(&did)
            .expect("development service full id must use a registered adapter");
        Self {
            service_id,
            service_resolution: arkret_models_identity::ResolutionCommitment {
                did,
                method_history_head: "development-unverified".to_owned(),
                version_id: "development-unverified".to_owned(),
            },
            trust_domain,
            service_kind,
            protocol_version: ServiceProtocolVersion::V1,
            supported_profiles: Vec::new(),
            profile_bindings: BTreeMap::new(),
            supported_operation_bundles,
            transport_bindings,
            supported_features: Vec::new(),
            calendar_tzdb_versions: Vec::new(),
            authentication_metadata: AuthenticationMetadata::minimal(),
            limits: ServerLimits::default(),
            plaintext_visibility: PlaintextVisibility::none(),
            receive_policy_constraints: None,
            verified_profiles: Vec::new(),
            interop_surfaces: Vec::new(),
            invite_addressing: None,
            development_mode: true,
            rate_limit_policy: RateLimitPolicy::unspecified(),
            egress_network_policy: None,
            resource_kinds: Vec::new(),
            extensions: XExtensionMap::default(),
        }
    }

    /// Validate the cross-field invariants:
    /// - `verified_profiles` MUST be empty when `development_mode = true`.
    pub fn validate(&self) -> Result<()> {
        debug_assert_eq!(self.protocol_version, ServiceProtocolVersion::V1);
        if self.service_kind == ServiceKind::Station
            && !self
                .service_resolution
                .did
                .as_str()
                .starts_with("did:webvh:")
        {
            return Err(WireError::Protocol(format!(
                "Station identity requires did:webvh ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if project_did_to_core_id(&self.service_resolution.did)? != self.service_id
            || self.service_resolution.method_history_head.is_empty()
            || self.service_resolution.version_id.is_empty()
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: service_resolution does not project to service_id ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if !self.service_kind.valid_in("service_describe") {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: service_kind={} is not valid in service_describe ({})",
                self.service_kind.as_str(),
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if self
            .supported_operation_bundles
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: supported_operation_bundles must be unique and canonical-sorted ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        let mut operation_pairs = BTreeSet::from([DISCOVERY_BOOTSTRAP_BINDING]);
        for bundle_id in &self.supported_operation_bundles {
            let bundle = operation_bundle_descriptor(bundle_id).ok_or_else(|| {
                WireError::Protocol(format!(
                    "ServiceDescribe: unknown operation bundle {bundle_id} ({})",
                    ErrorCode::SCHEMA_VIOLATION
                ))
            })?;
            if bundle.service_kind != self.service_kind {
                return Err(WireError::Protocol(format!(
                    "ServiceDescribe: bundle {bundle_id} belongs to {}, not {} ({})",
                    bundle.service_kind,
                    self.service_kind,
                    ErrorCode::SCHEMA_VIOLATION
                )));
            }
            operation_pairs.extend(bundle.members.iter().copied());
        }
        let transport_kinds = self
            .transport_bindings
            .iter()
            .map(TransportBinding::kind)
            .collect::<BTreeSet<_>>();
        if self
            .transport_bindings
            .iter()
            .enumerate()
            .any(|(index, transport)| {
                transport.validate().is_err()
                    || self.transport_bindings[..index].contains(transport)
            })
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: transport_bindings contain an invalid or duplicate entry ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if operation_pairs
            .iter()
            .any(|pair| !transport_kinds.contains(&pair.binding_kind))
            || transport_kinds.iter().any(|kind| {
                !operation_pairs
                    .iter()
                    .any(|pair| pair.binding_kind == *kind)
            })
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: transport_bindings must exactly cover advertised and bootstrap binding kinds ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if self
            .supported_features
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: supported_features must be unique and canonical-sorted ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        for feature_id in &self.supported_features {
            let feature = feature_descriptor(feature_id).ok_or_else(|| {
                WireError::Protocol(format!(
                    "ServiceDescribe: unknown feature {feature_id} ({})",
                    ErrorCode::SCHEMA_VIOLATION
                ))
            })?;
            if feature.status == FeatureStatus::TestOnly
                || (!feature.service_kinds.is_empty()
                    && !feature.service_kinds.contains(&self.service_kind))
                || feature
                    .required_operation_pairs
                    .iter()
                    .any(|pair| !operation_pairs.contains(pair))
                || feature.required_profiles.iter().any(|profile| {
                    !self
                        .supported_profiles
                        .iter()
                        .any(|actual| actual == profile)
                })
                || feature
                    .required_limits
                    .iter()
                    .any(|limit| !self.limits.has_limit(limit))
                || feature
                    .conflicts
                    .iter()
                    .any(|conflict| self.supported_features.iter().any(|id| id == conflict))
            {
                return Err(WireError::Protocol(format!(
                    "ServiceDescribe: feature {feature_id} prerequisites are not satisfied ({})",
                    ErrorCode::SCHEMA_VIOLATION
                )));
            }
        }
        let advertises_invite_addressing = self
            .supported_features
            .iter()
            .any(|feature| feature == FeatureDescriptor::INVITE_ADDRESSING_V1);
        if advertises_invite_addressing != self.invite_addressing.is_some() {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: invite_addressing and ak.feature.invite_addressing.v1 must appear together ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        for profile in &self.verified_profiles {
            validate_bounded_non_typed_identifier(&profile.verification_run_handle, 256)
                .map_err(|error| WireError::Protocol(error.into()))?;
        }
        if self.development_mode && !self.verified_profiles.is_empty() {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: development_mode=true forbids non-empty verified_profiles \
                 ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        let claims_calendar = self.supported_profiles.iter().any(|profile| {
            matches!(
                profile.as_str(),
                ProfileId::CALENDAR_EVENT_V1 | ProfileId::CALENDAR_NOTIFICATION_DISPATCH_V1
            )
        });
        let valid_tzdb_version = |version: &str| {
            let bytes = version.as_bytes();
            bytes.len() == 5
                && bytes[..4].iter().all(u8::is_ascii_digit)
                && bytes[4].is_ascii_lowercase()
        };
        let unique_tzdb_versions = self
            .calendar_tzdb_versions
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            == self.calendar_tzdb_versions.len();
        if (claims_calendar && self.calendar_tzdb_versions.is_empty())
            || !unique_tzdb_versions
            || self
                .calendar_tzdb_versions
                .iter()
                .any(|version| !valid_tzdb_version(version))
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: Calendar profile claims require a non-empty, unique \
                 calendar_tzdb_versions release set ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if self.profile_bindings.iter().any(|(profile, binding)| {
            binding.carrier.is_empty()
                || !self
                    .supported_profiles
                    .iter()
                    .any(|supported| supported == profile)
        }) {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: profile_bindings must reference supported_profiles and \
                 carry a non-empty carrier ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if self.extensions.keys().any(|key| {
            let mut suffix = key.strip_prefix("x_").map(str::bytes).into_iter().flatten();
            !suffix.next().is_some_and(|byte| byte.is_ascii_lowercase())
                || !suffix
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        }) {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: extension keys must match ^x_[a-z][a-z0-9_]*$ ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        if self.service_kind == ServiceKind::DirectoryService
            && self.resource_kinds.as_slice() != [DirectoryResourceKind::Realm]
        {
            return Err(WireError::Protocol(format!(
                "ServiceDescribe: service_kind=directory_service indexes only public Realm metadata ({})",
                ErrorCode::SCHEMA_VIOLATION
            )));
        }
        Ok(())
    }

    /// Whether the bootstrap binding or an advertised bundle provides this operation.
    pub fn supports_operation(&self, operation_id: ServiceOperationId) -> bool {
        DISCOVERY_BOOTSTRAP_BINDING.operation_id == operation_id
            || self
                .supported_operation_bundles
                .iter()
                .filter_map(|id| operation_bundle_descriptor(id))
                .flat_map(|bundle| bundle.members)
                .any(|pair| pair.operation_id == operation_id)
    }

    pub fn supports_operation_binding(
        &self,
        operation_id: ServiceOperationId,
        binding_kind: BindingKind,
    ) -> bool {
        DISCOVERY_BOOTSTRAP_BINDING
            == (OperationBindingPair {
                operation_id,
                binding_kind,
            })
            || self
                .supported_operation_bundles
                .iter()
                .filter_map(|id| operation_bundle_descriptor(id))
                .flat_map(|bundle| bundle.members)
                .any(|pair| pair.operation_id == operation_id && pair.binding_kind == binding_kind)
    }

    /// Select the first server-preferred transport which both the exact
    /// operation bundle and the caller support.
    pub fn select_transport_binding<'a>(
        &'a self,
        operation_id: ServiceOperationId,
        locally_supported: &[BindingKind],
    ) -> Option<&'a TransportBinding> {
        self.transport_bindings.iter().find(|transport| {
            let kind = transport.kind();
            locally_supported.contains(&kind) && self.supports_operation_binding(operation_id, kind)
        })
    }
}

#[cfg(test)]
mod tests;

include!("generated/service_description_contracts.rs");

arkret_wire::wire_enum_subset!(
    described_service,
    super::ServiceKind,
    AppletService
        | BlobNode
        | DirectoryService
        | IdentityRegistry
        | MediaService
        | Station
        | PushGateway
);

mod profiles;
pub use profiles::*;
