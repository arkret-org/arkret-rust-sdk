use super::*;

/// Profile-specific interoperable carrier binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ProfileBinding {
    pub carrier: String,
}

/// Closed `authentication_metadata.did_binding_methods[]` vocabulary.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DidBindingMethod {
    SessionDpop,
    SessionHttpSignature,
    DidHttpSignature,
}

pub(super) fn deserialize_did_binding_methods<'de, D>(
    deserializer: D,
) -> std::result::Result<arkret_canonical::OptionalField<Vec<DidBindingMethod>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let methods = Vec::<DidBindingMethod>::deserialize(deserializer)?;
    if methods.iter().copied().collect::<BTreeSet<_>>().len() != methods.len() {
        return Err(serde::de::Error::custom(
            "did_binding_methods must contain unique values",
        ));
    }
    Ok(methods.into())
}

/// Strongly-typed `authentication_metadata` block of the service-describe response.
/// Mirrors `service-describe.schema.json#/properties/authentication_metadata`. Every
/// declared field is optional or defaulted so a conforming service that sends
/// only what the schema declares still deserializes; the `extra` flatten
/// round-trips only the closed `x_*` extension namespace.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub account_authority: Option<AccountAuthority>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub methods: arkret_canonical::OptionalField<Vec<AuthenticationMethod>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent",
        deserialize_with = "deserialize_did_binding_methods"
    )]
    pub did_binding_methods: arkret_canonical::OptionalField<Vec<DidBindingMethod>>,
    /// Closed `x_*` metadata extensions. These values are protocol-inert.
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extra: XExtensionMap,
}

impl AuthenticationMetadata {
    /// Convenience constructor for tests / mocks: leaves every field
    /// empty / `None`.
    pub fn minimal() -> Self {
        Self {
            account_authority: None,
            methods: Default::default(),
            did_binding_methods: Default::default(),
            extra: XExtensionMap::default(),
        }
    }
}

/// Mirrors `service-describe.schema.json#/$defs/account_authority`. Carries
/// the client-visible Account Authority origin and the gate/account base URL
/// from which all `/_arkret/gate/account/*` endpoints are derived.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAuthority {
    pub origin: WebOrigin,
    pub gate_account_base_url: String,
    /// Closed `x_*` metadata extensions. These values are protocol-inert.
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extra: XExtensionMap,
}

/// Mirrors `service-describe.schema.json#/$defs/authentication_method`. Describes a
/// single proof provider, its discovery metadata and the proof kind accepted
/// by the Account Authority.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationMethod {
    pub method: AuthMethodKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub issuer_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub provider_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub openid_configuration_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    pub grant_exchange: AccountHandoffExchange,
    /// Closed `x_*` metadata extensions. These values are protocol-inert.
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extra: XExtensionMap,
}

/// `method` discriminant for [`AuthenticationMethod`]. Mirrors the closed enum in
/// `service-describe.schema.json#/$defs/authentication_method/properties/method`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethodKind {
    Oidc,
    Passkey,
    DevicePairing,
    RecoveryChallenge,
    Gnap,
}

/// Mirrors `service-describe.schema.json#/$defs/account_handoff_exchange`. The
/// OIDC discovery describes the only authorization-code consumer: account
/// handoff. SessionGrant issue is a later, separately authenticated operation.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountHandoffExchange {
    pub kind: AuthGrantExchangeKind,
    /// Closed `x_*` metadata extensions. These values are protocol-inert.
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extra: XExtensionMap,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthGrantExchangeKind {
    #[serde(rename = "account_handoff")]
    AccountHandoff,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressNetworkPolicy {
    pub policy_revision: u64,
    pub private_network_default: EgressPrivateNetworkDefault,
    #[serde(default)]
    pub protected_purposes: Vec<EgressProtectedPurpose>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_private_exceptions: Vec<EgressPrivateException>,
    pub dns_rebind_protection_enabled: bool,
    pub redirect_recheck_required: bool,
}

impl EgressNetworkPolicy {
    /// Fail-closed baseline recommended for public service descriptions.
    pub fn deny_private_defaults() -> Self {
        Self {
            policy_revision: 1,
            private_network_default: EgressPrivateNetworkDefault::Deny,
            protected_purposes: EgressProtectedPurpose::ALL.to_vec(),
            denied_cidrs: Vec::new(),
            allowed_cidrs: Vec::new(),
            allowed_private_exceptions: Vec::new(),
            dns_rebind_protection_enabled: true,
            redirect_recheck_required: true,
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPrivateNetworkDefault {
    Deny,
    DenyUnlessExplicitException,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressProtectedPurpose {
    DidResolution,
    Federation,
    MediaFetch,
    RealmStateSnapshotFetch,
    Webhook,
    Applet,
    Agent,
    Directory,
    Push,
}

impl EgressProtectedPurpose {
    pub const ALL: &'static [Self] = &[
        Self::DidResolution,
        Self::Federation,
        Self::MediaFetch,
        Self::RealmStateSnapshotFetch,
        Self::Webhook,
        Self::Applet,
        Self::Agent,
        Self::Directory,
        Self::Push,
    ];
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPrivateException {
    pub purpose: String,
    pub service_id: DidCoreId,
    pub trust_domain: TrustDomainId,
    pub cidrs: Vec<String>,
    #[serde(deserialize_with = "deserialize_egress_private_exception_ports")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub development_only: Option<bool>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

pub(super) fn deserialize_egress_private_exception_ports<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<u16>, D::Error> {
    let ports = Vec::<u16>::deserialize(deserializer)?;
    if ports.is_empty()
        || ports.contains(&0)
        || ports.iter().collect::<BTreeSet<_>>().len() != ports.len()
    {
        return Err(serde::de::Error::custom(
            "private egress exception requires unique nonzero ports",
        ));
    }
    Ok(ports)
}

/// Wire-level entry in
/// [`ServiceDescribe::verified_profiles`]. Mirrors
/// `service-describe.schema.json#/properties/verified_profiles/items`:
/// requires a verification run id, artifact hash, artifact reference,
/// verifier DID, issuer signature, and timestamp so consumers can pin the
/// claim to an auditable run.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VerifiedProfileEntry {
    pub profile_id: String,
    pub claim_kind: ConformanceVerifiedKind,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub verification_run_id: String,
    pub artifact_digest: String,
    pub artifact_ref: String,
    pub verifier_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub verified_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
    pub signature: String,
    #[serde(default, flatten)]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub extra: BTreeMap<String, Value>,
}

/// `claim_kind` discriminant for [`VerifiedProfileEntry`]. Conformance
/// Verifier neutralization (2026-06-10) renamed `cotest_verified` →
/// `conformance_verified`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformanceVerifiedKind {
    ConformanceVerified,
}

impl InteropSurfaceEntry {
    pub fn new(name: impl Into<String>, kind: InteropSurfaceKind) -> Self {
        Self {
            name: name.into(),
            kind,
            since: None,
            notes: None,
        }
    }

    pub fn mimi_passthrough(name: impl Into<String>) -> Self {
        Self::new(name, InteropSurfaceKind::MimiPassthrough)
    }

    pub fn external_interop(name: impl Into<String>) -> Self {
        Self::new(name, InteropSurfaceKind::ExternalInterop)
    }

    pub fn delegated_resolver(name: impl Into<String>) -> Self {
        Self::new(name, InteropSurfaceKind::DelegatedResolver)
    }

    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }
}

/// Closed enum of interop-surface kinds the spec recognises.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteropSurfaceKind {
    MimiPassthrough,
    ExternalInterop,
    DelegatedResolver,
}

/// Strongly-typed [`ServiceDescribe::plaintext_visibility`]. Mirrors
/// `service-describe.schema.json#/properties/plaintext_visibility`: the
/// object is closed (`additionalProperties: false`) apart from `x_*`
/// extensions, which the `extra` flatten captures. An all-empty value
/// (`PlaintextVisibility::default()`) means the service claims no plaintext
/// classes.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PlaintextVisibility {
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<String>)))]
    pub data_classes: arkret_canonical::OptionalField<Vec<PlaintextDataClassKind>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_visibility: Option<PlaintextMaxVisibility>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub event_kinds: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub payload_paths: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub blob_purposes: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub projection_outputs: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub notes: Option<String>,
    /// `x_*` extension keys (`additionalProperties: false` otherwise).
    #[serde(default, flatten)]
    pub extra: XExtensionMap,
}

impl PlaintextVisibility {
    /// The service receives no plaintext or reversible-derived content.
    pub fn none() -> Self {
        Self::default()
    }
}

/// `max_visibility` discriminant for [`PlaintextVisibility`]. Mirrors the
/// closed enum in
/// `service-describe.schema.json#/properties/plaintext_visibility/properties/max_visibility`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaintextMaxVisibility {
    None,
    DerivedPlaintext,
    PrivatePlaintext,
}

/// Strongly-typed [`ServiceDescribe::rate_limit_policy`]. Mirrors
/// `service-describe.schema.json#/properties/rate_limit_policy`
/// (closed object).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitPolicy {
    pub policy_tag: String,
    pub entries: Vec<RateLimitEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub effective_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub cache_ttl_ms: Option<u64>,
}

impl RateLimitPolicy {
    /// An empty policy: no predictable endpoint-level rate limit beyond
    /// generic abuse protection (schema: empty `entries[]`).
    pub fn unspecified() -> Self {
        Self {
            policy_tag: "1".to_owned(),
            ..Self::default()
        }
    }

    /// Convenience: a single service-wide windowed limit of
    /// `max_request_count` per 60s.
    pub fn windowed_per_minute(max_request_count: u32) -> Self {
        Self {
            policy_tag: "1".to_owned(),
            entries: vec![RateLimitEntry {
                endpoint: Some("/".to_owned()),
                rate_limit_scope: RateLimitScope::Single("service".to_owned()),
                window_ms: Some(60_000),
                max_request_count: Some(max_request_count.max(1)),
                ..RateLimitEntry::default()
            }],
            ..Self::default()
        }
    }
}

/// One entry of [`RateLimitPolicy::entries`]. The scope is required.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    pub rate_limit_scope: RateLimitScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_request_count: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub burst_request_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_event_count_per_batch: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub next_retry_at: Option<Timestamp>,
}

impl Default for RateLimitScope {
    fn default() -> Self {
        Self::Single("service".to_owned())
    }
}

/// `rate_limit_scope` is `string | string[]` in the schema.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RateLimitScope {
    Single(String),
    Multiple(Vec<String>),
}
