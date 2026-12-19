//! Validated string scalars used by closed wire models.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;

use arkret_identifiers::{EventId, GrantId};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::Value;

/// Counterpart for JSON Schema string definitions with `minLength: 1`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct NonEmptyString(String);

impl NonEmptyString {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.is_empty() {
            return Err("value must not be empty");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for NonEmptyString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for NonEmptyString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for NonEmptyString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for NonEmptyString {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<NonEmptyString> for String {
    fn from(value: NonEmptyString) -> Self {
        value.into_string()
    }
}

impl Serialize for NonEmptyString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NonEmptyString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Arkret protocol kind matching `^ak\.[a-z0-9_]+(\.[a-z0-9_]+)*$`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ProtocolKind(String);

impl ProtocolKind {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        let Some(suffix) = value.strip_prefix("ak.") else {
            return Err("protocol kind must start with ak.");
        };
        if suffix.split('.').any(|segment| {
            segment.is_empty()
                || !segment.chars().all(|character| {
                    character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
                })
        }) {
            return Err("protocol kind contains an invalid segment");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for ProtocolKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for ProtocolKind {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for ProtocolKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl PartialEq<str> for ProtocolKind {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for ProtocolKind {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl TryFrom<String> for ProtocolKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ProtocolKind> for String {
    fn from(value: ProtocolKind) -> Self {
        value.into_string()
    }
}

impl<'de> Deserialize<'de> for ProtocolKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

fn split_versioned_ref(value: &str) -> Option<&str> {
    let (prefix, version) = value.rsplit_once(".v")?;
    if prefix.is_empty() || version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(prefix)
}

macro_rules! validated_wire_string {
    ($(#[$meta:meta])* $name:ident, $validator:expr, $error:literal) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        #[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
                let value = value.into();
                if !$validator(&value) {
                    return Err($error);
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = &'static str;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.into_string()
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(de::Error::custom)
            }
        }
    };
}

fn is_profile_ref(value: &str) -> bool {
    let Some(prefix) = split_versioned_ref(value) else {
        return false;
    };
    prefix
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && prefix.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

fn is_feature_ref(value: &str) -> bool {
    let Some(prefix) = split_versioned_ref(value) else {
        return false;
    };
    let segments = prefix.split('.').collect::<Vec<_>>();
    let domain_segment = |segment: &&str| {
        segment
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    let feature_segment = |segment: &&str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    };

    if segments.first() == Some(&"cx") {
        return segments.len() >= 2 && segments[1..].iter().all(feature_segment);
    }
    (2..segments.len()).any(|feature_start| {
        segments[..feature_start].iter().all(domain_segment)
            && segments[feature_start..].iter().all(feature_segment)
    })
}

validated_wire_string!(
    /// Canonical A-label domain in an invite receive policy.
    CanonicalDomain,
    |value: &str| crate::validate_canonical_idna_domain(value).is_ok(),
    "expected a canonical lowercase A-label domain"
);

validated_wire_string!(
    /// Human-readable audit explanation matching
    /// `string-profiles.schema.json#/$defs/audit_reason_text`.
    AuditReasonText,
    |value: &str| crate::validate_short_text(value, 1024).is_ok(),
    "audit reason must be NFC short text containing 1..=1024 code points"
);

validated_wire_string!(
    /// Open profile identifier matching the Event Envelope `profile_ref` grammar.
    ///
    /// Unknown but well-formed profile IDs are preserved so registry evolution
    /// remains forward compatible; admission decides whether they are supported.
    ProfileRef,
    is_profile_ref,
    "profile reference must match ^[a-z0-9][a-z0-9_.-]*\\.v[0-9]+$"
);

validated_wire_string!(
    /// Open feature identifier matching the Event Envelope `feature_ref` grammar.
    ///
    /// Unknown but well-formed feature IDs survive decoding. Event admission
    /// still fails closed when a required feature is unsupported.
    FeatureRef,
    is_feature_ref,
    "feature reference does not match the Event Envelope feature_ref grammar"
);

pub const OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF: &str = "ak.authority.owned_agent_birth_anchor.v1";

fn is_authorization_ref(value: &str) -> bool {
    value == crate::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1
        || value == crate::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1
        || value == crate::AuthoritySourceId::DIRECT_CONVERSATION_REPAIR_V1
        || value == OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF
        || crate::MembershipCompensationDelegationRef::new(value).is_ok()
        || GrantId::new(value).is_ok()
        || EventId::new(value).is_ok()
        || DidUrl::new(value).is_ok()
}

validated_wire_string!(
    /// Closed Event Envelope authorization source reference.
    ///
    /// The schema admits a grant, an accepted authorization Event, a DID
    /// delegation URL, membership-compensation delegation, or a registered
    /// authority-source constant.
    AuthorizationRef,
    is_authorization_ref,
    "authorization reference must be a grant, event, DID delegation URL, or registered authority constant"
);

impl From<GrantId> for AuthorizationRef {
    fn from(value: GrantId) -> Self {
        Self(value.into_string())
    }
}

impl From<EventId> for AuthorizationRef {
    fn from(value: EventId) -> Self {
        Self(value.into_string())
    }
}

impl From<DidUrl> for AuthorizationRef {
    fn from(value: DidUrl) -> Self {
        Self(value.to_string())
    }
}

macro_rules! non_empty_wire_string {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
        #[serde(transparent)]
        pub struct $name(NonEmptyString);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
                NonEmptyString::new(value).map(Self)
            }

            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }

            pub fn into_string(self) -> String {
                self.0.into_string()
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = &'static str;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.into_string()
            }
        }
    };
}

/// `common-ids.schema.json#/$defs/mls_group_id`: `^[A-Za-z0-9_-]{43}$`.
///
/// 43 characters is not a style choice — it is base64url without padding of a
/// 32-byte SHA-256 digest, so any other length means the value did not come out
/// of the v1 derivation. Checking it here is what stops the pre-2218 reversible
/// encoding (a variable-length base64url of the scope key bytes) from being
/// accepted as a second spelling of the same field.
fn is_mls_group_id(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

validated_wire_string!(
    /// MLS group identifier carried by event payloads and governance bindings.
    ///
    /// Always `base64url_no_pad(SHA-256(UTF8("ak.mls.group_id.v1") || 0x00 ||
    /// canonical_effective_scope_key_bytes(effective_scope)))`, derived by the
    /// reducer and the SDK from the effective scope alone — actors never submit
    /// it. Derive it with [`crate::ScopeRef::canonical_mls_group_id`]; this type
    /// only guarantees the shape, not that the value belongs to any particular
    /// scope, and by design nothing can recover the scope from it.
    MlsGroupId,
    is_mls_group_id,
    "mls group id must be 43 base64url characters (SHA-256 of the scope key)"
);

non_empty_wire_string!(
    /// Non-empty identifier for the selected MIMI interoperability profile.
    MimiInteropProfileId
);

non_empty_wire_string!(
    /// Non-empty identifier for a MIMI content profile.
    ContentProfileId
);

/// Join-policy gate identifier, unique within one policy `gates[]`.
///
/// Counterpart for
/// `event-payload.schema.json#/$defs/join_policy_gate_id`. The definition site
/// and every reference site (`gate_proofs[].gate_id`, `Answer.gate_id`) share
/// this one type, so the two lexical spaces cannot drift
/// (`zh/governance/join-policy.md` §3.1).
///
/// The lexical floor is the `document_local_symbol` rule of
/// `common-fields.md` §2.1: the value MUST NOT reuse the `ak:` namespace that
/// `typed_object_id` and `responsibility_did` own exclusively, so the
/// constructor rejects that prefix fail-closed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct JoinPolicyGateId(String);

impl JoinPolicyGateId {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.is_empty() || value.len() > 64 {
            return Err("join policy gate id must contain 1 to 64 ASCII characters");
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
        {
            return Err("join policy gate id contains a character outside [A-Za-z0-9._:-]");
        }
        if value.starts_with("ak:") {
            return Err(
                "join policy gate id must not start with ak:, a lexical space reserved for typed object ids and responsibility DIDs",
            );
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for JoinPolicyGateId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for JoinPolicyGateId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for JoinPolicyGateId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for JoinPolicyGateId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Deployment-local short-lived account/auth artifact identifier matching
/// `^(?!ak:)[A-Za-z0-9._:-]{1,128}$`.
///
/// The value is an `opaque_correlation` carrier, so its lexical space is
/// disjoint from the `ak:` typed-ID namespace that `typed_object_id` and
/// `responsibility_did` own exclusively (`common-fields.md` §2.1). A producer
/// that spells a deployment-local artifact as `ak:<kind>:<token>` is minting an
/// unregistered typed id, so the constructor rejects the prefix fail-closed
/// rather than letting the value reach the wire.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct OpaqueLocalId(String);

impl OpaqueLocalId {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.is_empty() || value.len() > 128 {
            return Err("opaque local id must contain 1 to 128 ASCII characters");
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
        {
            return Err("opaque local id contains a character outside [A-Za-z0-9._:-]");
        }
        if value.starts_with("ak:") {
            return Err(
                "opaque local id must not start with ak:, a lexical space reserved for typed object ids and responsibility DIDs",
            );
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for OpaqueLocalId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for OpaqueLocalId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for OpaqueLocalId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for OpaqueLocalId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<OpaqueLocalId> for String {
    fn from(value: OpaqueLocalId) -> Self {
        value.into_string()
    }
}

impl<'de> Deserialize<'de> for OpaqueLocalId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Wire encoding of the MLS claim challenge and idempotency key.
pub mod claim_request_id {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Base64UrlString;

    pub fn serialize<S: Serializer>(
        value: &Base64UrlString,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        if !(22..=128).contains(&value.as_str().len()) {
            return Err(serde::ser::Error::custom(
                "claim_request_id must contain 22..128 base64url characters",
            ));
        }
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Base64UrlString, D::Error> {
        let value = Base64UrlString::deserialize(deserializer)?;
        if !(22..=128).contains(&value.as_str().len()) {
            return Err(serde::de::Error::custom(
                "claim_request_id must contain 22..128 base64url characters",
            ));
        }
        Ok(value)
    }
}

/// Non-empty unpadded base64url value (`[A-Za-z0-9_-]+`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct Base64UrlString(String);

impl zeroize::Zeroize for Base64UrlString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl Base64UrlString {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.is_empty()
            || !value.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
        {
            return Err("value must be non-empty unpadded base64url");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for Base64UrlString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for Base64UrlString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for Base64UrlString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for Base64UrlString {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Base64UrlString> for String {
    fn from(value: Base64UrlString) -> Self {
        value.into_string()
    }
}

impl<'de> Deserialize<'de> for Base64UrlString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Open JSON object that is required to contain at least one property.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct NonEmptyJsonObject(BTreeMap<String, Value>);

impl NonEmptyJsonObject {
    pub fn new(values: BTreeMap<String, Value>) -> Result<Self, &'static str> {
        if values.is_empty() {
            return Err("JSON object must contain at least one property");
        }
        Ok(Self(values))
    }

    pub fn as_map(&self) -> &BTreeMap<String, Value> {
        &self.0
    }
}

impl<'de> Deserialize<'de> for NonEmptyJsonObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let values = BTreeMap::<String, Value>::deserialize(deserializer)?;
        Self::new(values).map_err(de::Error::custom)
    }
}

/// Canonical MIMI room URI accepted by `mimi_room_binding_payload`.
///
/// The value is the `ak.component.mimi.room_binding.v1` typed-result subject source, so
/// it is a closed canonical form rather than a free URI
/// (`zh/extensions/mimi-interop.md` §4). Two spellings of one room would
/// otherwise each own a "first accepted binding" and the `revoked` terminal
/// state could be bypassed by respelling, because the subject is what names
/// the current state the binding writes to. A non-canonical value is
/// rejected here; it is never normalized and then accepted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiRoomUri(String);

/// Closed upper bound on the canonical wire form, in octets.
const MIMI_ROOM_URI_MAX_LEN: usize = 512;

/// The scheme's default port. Writing it explicitly is a second spelling of the
/// same room, so it is rejected rather than stripped.
const MIMI_DEFAULT_PORT: u32 = 443;

impl MimiRoomUri {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.len() > MIMI_ROOM_URI_MAX_LEN {
            return Err("MIMI room URI exceeds the canonical 512-octet bound");
        }
        let Some(rest) = value.strip_prefix("mimi://") else {
            return Err("MIMI room URI must start with a lowercase mimi:// scheme");
        };
        if rest.contains(['?', '#']) {
            return Err("MIMI room URI must not carry a query or a fragment");
        }
        let Some((authority, path)) = rest.split_once('/') else {
            return Err("MIMI room URI must carry at least one non-empty path segment");
        };
        validate_mimi_authority(authority)?;
        validate_mimi_path(path)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `host[:port]` with no userinfo, lowercase A-label host, and a port that is
/// neither zero-padded nor the default.
fn validate_mimi_authority(authority: &str) -> Result<(), &'static str> {
    if authority.contains('@') {
        return Err("MIMI room URI authority must not carry userinfo");
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty() {
        return Err("MIMI room URI host must not be empty");
    }
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            return Err("MIMI room URI host label must not be empty");
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        {
            return Err("MIMI room URI host must be a lowercase A-label");
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err("MIMI room URI host label must not start or end with a hyphen");
        }
    }
    let Some(port) = port else {
        return Ok(());
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("MIMI room URI port must be decimal digits");
    }
    if port.starts_with('0') {
        return Err("MIMI room URI port must not have a leading zero");
    }
    let parsed = port
        .parse::<u32>()
        .map_err(|_| "MIMI room URI port is out of range")?;
    if parsed == 0 || parsed > 65_535 {
        return Err("MIMI room URI port is out of range");
    }
    if parsed == MIMI_DEFAULT_PORT {
        return Err("MIMI room URI must omit the default port");
    }
    Ok(())
}

/// At least one non-empty segment, no dot segments, no trailing slash, and
/// RFC 3986 §6.2.2.2 minimal percent-encoding with upper-case hex.
fn validate_mimi_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Err("MIMI room URI must carry at least one non-empty path segment");
    }
    for segment in path.split('/') {
        if segment.is_empty() {
            return Err("MIMI room URI path must not contain an empty segment");
        }
        if segment == "." || segment == ".." {
            return Err("MIMI room URI path must not contain a dot segment");
        }
        validate_mimi_segment(segment)?;
    }
    Ok(())
}

fn validate_mimi_segment(segment: &str) -> Result<(), &'static str> {
    let bytes = segment.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let (Some(high), Some(low)) = (bytes.get(index + 1), bytes.get(index + 2)) else {
                return Err("MIMI room URI percent escape is truncated");
            };
            if !is_upper_hex(*high) || !is_upper_hex(*low) {
                return Err("MIMI room URI percent escape must use upper-case hex");
            }
            let octet = hex_value(*high) * 16 + hex_value(*low);
            if is_uri_unreserved(octet) {
                return Err("MIMI room URI must not percent-encode an unreserved octet");
            }
            index += 3;
            continue;
        }
        if !is_uri_unreserved(byte)
            && !matches!(byte, b'!' | b'$' | b'&' | b'\'' | b'(' | b')')
            && !matches!(byte, b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@')
        {
            return Err("MIMI room URI path segment carries an unencoded reserved octet");
        }
        index += 1;
    }
    Ok(())
}

const fn is_uri_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

const fn is_upper_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'A'..=b'F')
}

const fn hex_value(byte: u8) -> u8 {
    if byte.is_ascii_digit() {
        byte - b'0'
    } else {
        byte - b'A' + 10
    }
}

impl AsRef<str> for MimiRoomUri {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for MimiRoomUri {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for MimiRoomUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MimiRoomUri {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Non-room MIMI URI (`mimi-interop.schema.json#/$defs/mimi_uri`).
///
/// Provider ids and identifier-query targets are ordinary MIMI URIs: they never
/// address an Arkret typed result, so they carry none of the canonicalization duties
/// [`MimiRoomUri`] does and MUST NOT be substituted for one. A provider id such
/// as `mimi://provider.example` has no path segment at all and is deliberately
/// outside the room form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct MimiUri(String);

impl MimiUri {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        let Some(rest) = value.strip_prefix("mimi://") else {
            return Err("MIMI URI must start with mimi://");
        };
        if rest.is_empty() || rest.chars().any(char::is_whitespace) {
            return Err("MIMI URI must contain a non-whitespace authority");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MimiUri {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for MimiUri {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for MimiUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MimiUri {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// DID URL with a required verification-method fragment.
///
/// This type names one key or verification method at a DID proof boundary. It
/// is not a subject identifier, membership key, route key, or authority
/// instance: callers must project its bare controller to [`crate::DidCoreId`]
/// and independently verify the applicable historical or accepted-at evidence
/// before treating the referenced key as authorized.
///
/// Mirrors `common-ids.schema.json#/$defs/did_url`
/// (`^did:[a-z0-9]+:[^\s#?]+#[A-Za-z0-9._:-]+$`): the method-specific
/// identifier rejects whitespace, `#` and `?`, while the fragment is limited to
/// `[A-Za-z0-9._:-]`.
///
/// Note: a few other v1 schemas spell the fragment as `[^\s]+` / `[^\s#]+`,
/// which is wider than `common-ids#/$defs/did_url`. That inconsistency is
/// registered as a spec gap; this type deliberately enforces the strictest of
/// the published patterns (`common-ids#/$defs/did_url`), which every existing
/// fixture already satisfies.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct DidUrl(String);

impl DidUrl {
    /// Match a device method by its native fragment and the controller's stable identity.
    pub fn binds_device(&self, principal: &crate::DidCoreId, device: &crate::DeviceId) -> bool {
        let Some((controller, fragment)) = self.as_str().rsplit_once('#') else {
            return false;
        };
        fragment == device.as_str()
            && crate::Did::new(controller.to_owned())
                .and_then(|did| crate::project_did_to_core_id(&did))
                .is_ok_and(|core| core == *principal)
    }

    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        let Some(without_scheme) = value.strip_prefix("did:") else {
            return Err("DID URL must start with did:");
        };
        let Some((method, method_specific)) = without_scheme.split_once(':') else {
            return Err("DID URL must include a method-specific identifier");
        };
        if method.is_empty()
            || !method
                .chars()
                .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        {
            return Err("DID URL method must contain lowercase ASCII letters or digits");
        }
        let Some((identifier, fragment)) = method_specific.split_once('#') else {
            return Err("DID URL must include a verification-method fragment");
        };
        // `split_once('#')` already cut at the first `#`, so `identifier` can
        // never carry another one; extra `#` land in `fragment` and are caught
        // by the fragment charset check below. `?` must be rejected explicitly:
        // the spec identifier class is `[^\s#?]+`.
        if identifier.is_empty()
            || identifier.chars().any(char::is_whitespace)
            || identifier.contains('?')
            || fragment.is_empty()
            || !fragment.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | ':' | '-')
            })
        {
            return Err("DID URL identifier or fragment is invalid");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for DidUrl {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for DidUrl {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for DidUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl PartialEq<str> for DidUrl {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for DidUrl {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for DidUrl {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<DidUrl> for str {
    fn eq(&self, other: &DidUrl) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<DidUrl> for &str {
    fn eq(&self, other: &DidUrl) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<DidUrl> for String {
    fn eq(&self, other: &DidUrl) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<'de> Deserialize<'de> for DidUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Ed25519 public key encoded as a `did:key` multibase value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(transparent)]
pub struct DidKey(String);

impl DidKey {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        let Some(multibase) = value.strip_prefix("did:key:z") else {
            return Err("Ed25519 DID key must start with did:key:z");
        };
        if multibase.is_empty()
            || !multibase.chars().all(|character| {
                character.is_ascii_alphanumeric() && !matches!(character, '0' | 'O' | 'I' | 'l')
            })
        {
            return Err("Ed25519 DID key must contain a base58btc multibase value");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for DidKey {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for DidKey {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for DidKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DidKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// Validate a bounded scoped handle without changing its UTF-8 literal.
pub fn validate_bounded_non_typed_identifier(
    value: &str,
    max_code_points: usize,
) -> Result<(), &'static str> {
    if value.is_empty() || value.starts_with("ak:") || value.chars().count() > max_code_points {
        return Err(
            "identifier must be nonempty, within its code-point bound and outside ak: namespace",
        );
    }
    Ok(())
}

fn deserialize_non_typed_with_limit<'de, D, T>(
    deserializer: D,
    max_code_points: usize,
) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    let value = T::deserialize(deserializer)?;
    validate_bounded_non_typed_identifier(value.as_ref(), max_code_points)
        .map_err(de::Error::custom)?;
    Ok(value)
}

/// Deserialize a scoped non-typed identifier of at most 256 Unicode code points.
pub fn deserialize_bounded_non_typed_identifier<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    deserialize_non_typed_with_limit(deserializer, 256)
}

/// Optional scoped handles reject explicit null; absence is handled by serde default.
pub fn deserialize_optional_bounded_non_typed_identifier<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    deserialize_bounded_non_typed_identifier(deserializer).map(Some)
}

/// Deserialize the existing stricter 64-code-point focus profile.
pub fn deserialize_focus_identifier<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    deserialize_non_typed_with_limit(deserializer, 64)
}

pub fn deserialize_optional_focus_identifier<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    deserialize_focus_identifier(deserializer).map(Some)
}

pub fn deserialize_bounded_non_typed_identifiers<'de, D, T>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    let values = Vec::<T>::deserialize(deserializer)?;
    for value in &values {
        validate_bounded_non_typed_identifier(value.as_ref(), 256).map_err(de::Error::custom)?;
    }
    Ok(values)
}

/// The secret-storage profile keeps its original ASCII vocabulary.
pub fn validate_secret_storage_identifier(value: &str) -> Result<(), &'static str> {
    validate_bounded_non_typed_identifier(value, 256)?;
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err("secret identifier violates its ASCII vocabulary");
    }
    Ok(())
}

pub fn deserialize_secret_storage_identifier<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + AsRef<str>,
{
    let value = T::deserialize(deserializer)?;
    validate_secret_storage_identifier(value.as_ref()).map_err(de::Error::custom)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_request_id_bounds_apply_in_both_directions() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Claim(#[serde(with = "claim_request_id")] Base64UrlString);

        for (length, accepted) in [(21, false), (22, true), (128, true), (129, false)] {
            let value = "A".repeat(length);
            assert_eq!(
                serde_json::from_value::<Claim>(serde_json::json!(value)).is_ok(),
                accepted
            );
            assert_eq!(
                serde_json::to_value(Claim(Base64UrlString::new(value).unwrap())).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn device_method_binds_both_controller_and_endpoint() {
        let principal = crate::DidCoreId::new("ak:did_core:web:member.example").unwrap();
        let device =
            crate::DeviceId::new("ak:device:0192d1a2-2210-728a-a89f-984dba8e3461").unwrap();
        let method = DidUrl::new(format!("did:web:member.example#{device}")).unwrap();
        assert!(method.binds_device(&principal, &device));

        let foreign = DidUrl::new(format!("did:web:other.example#{device}")).unwrap();
        assert!(!foreign.binds_device(&principal, &device));
        let other =
            DidUrl::new("did:web:member.example#ak:device:0192d1a2-2210-728a-a89f-984dba8e3462")
                .unwrap();
        assert!(!other.binds_device(&principal, &device));
    }

    #[test]
    fn audit_reason_text_enforces_unicode_and_length_profile() {
        assert!(AuditReasonText::new("审计说明\n第二行").is_ok());
        assert!(AuditReasonText::new("x".repeat(1024)).is_ok());
        assert!(AuditReasonText::new("").is_err());
        assert!(AuditReasonText::new("x".repeat(1025)).is_err());
        assert!(AuditReasonText::new("cafe\u{301}").is_err());
        assert!(AuditReasonText::new("bad\rreason").is_err());
    }

    #[test]
    fn open_profile_and_feature_refs_validate_shape_without_closing_the_registry() {
        let profile = ProfileRef::new("vendor.profile.future_mode.v42").unwrap();
        assert_eq!(profile.as_str(), "vendor.profile.future_mode.v42");
        assert!(ProfileRef::new("Vendor.profile.v1").is_err());
        assert!(ProfileRef::new("ak.profile.missing_version").is_err());

        let feature = FeatureRef::new("example.vendor.future_mode.v7").unwrap();
        assert_eq!(feature.as_str(), "example.vendor.future_mode.v7");
        assert!(FeatureRef::new("ak.feature.future_mode").is_err());
        assert!(FeatureRef::new("single.future_mode.v1").is_err());
    }

    #[test]
    fn authorization_ref_accepts_only_the_schema_union() {
        for value in [
            "ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM",
            "ak:event:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM",
            "did:web:alice.example#managed-controller",
            crate::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1,
            crate::AuthoritySourceId::DIRECT_CONVERSATION_REPAIR_V1,
        ] {
            assert!(AuthorizationRef::new(value).is_ok(), "{value}");
        }
        for value in [
            crate::AuthoritySourceId::SIDECAR_HOME_BOOTSTRAP_V1,
            "ak:grant:not-a-uuid",
            "did:web:alice.example",
            "future.authorization.source.v1",
        ] {
            assert!(AuthorizationRef::new(value).is_err(), "{value}");
        }
    }

    #[test]
    fn non_empty_wire_strings_reject_empty_input() {
        assert!(serde_json::from_str::<NonEmptyString>(r#"""#).is_err());
        assert!(serde_json::from_str::<MlsGroupId>(r#"""#).is_err());
        assert!(MimiInteropProfileId::new("").is_err());
        assert!(ContentProfileId::new("").is_err());
        assert!(OpaqueLocalId::new("").is_err());
        assert!(OpaqueLocalId::new("contains a space").is_err());
        assert!(OpaqueLocalId::new("a".repeat(129)).is_err());
        assert!(OpaqueLocalId::new("agent_runtime_approval:request-1").is_ok());
        assert!(MimiRoomUri::new("mimi://").is_err());
        assert!(MimiRoomUri::new("https://example.test/room").is_err());
        assert!(MimiUri::new("mimi://provider.example").is_ok());
        assert!(DidUrl::new("did:webvh:z6mkfixture:alice.example").is_err());
        assert!(DidUrl::new("did:webvh:z6mkfixture:alice.example#device-1").is_ok());
        assert!(Base64UrlString::new("").is_err());
        assert!(Base64UrlString::new("YWJjZA==").is_err());
        assert!(Base64UrlString::new("YWJjZA").is_ok());
        assert!(DidKey::new("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuVkhY7g94pVQyG98x").is_ok());
        assert!(DidKey::new("did:web:example.test#device").is_err());
        assert!(serde_json::from_str::<NonEmptyJsonObject>("{}").is_err());
        assert!(ProtocolKind::new("ak.secret.request").is_ok());
        assert!(ProtocolKind::new("ak.key..request").is_err());
        assert!(ProtocolKind::new("ak.Key.request").is_err());
        assert!(ProtocolKind::new("vendor.key.request").is_err());
    }

    /// `common-fields.md` §2.1: the `ak:` lexical space belongs exclusively to
    /// `typed_object_id` and `responsibility_did`. An `opaque_correlation`
    /// carrier that borrows the prefix mints an unregistered typed id, so the
    /// constructor rejects it instead of shipping the value.
    #[test]
    fn opaque_local_id_rejects_the_typed_id_lexical_space() {
        for value in [
            "ak:pushreg:0196419b-0000-7000-8000-000000000001",
            "ak:approval:request-1",
            "ak:",
        ] {
            assert!(OpaqueLocalId::new(value).is_err(), "{value}");
        }
        for value in [
            "pairing_request:0196419b-0000-7000-8000-000000000001",
            "akx:still-fine",
            "ak.not-a-typed-id",
        ] {
            assert!(OpaqueLocalId::new(value).is_ok(), "{value}");
        }
    }

    /// `zh/extensions/mimi-interop.md` §4: the room URI is a typed-result subject
    /// source, so every non-canonical spelling is rejected rather than
    /// normalized — two spellings would each own a "first accepted binding".
    #[test]
    fn mimi_room_uri_accepts_only_the_canonical_form() {
        for value in [
            "mimi://mimi.example.com/rooms/01JSMIMI",
            "mimi://mimi.example.com:8443/rooms/01JSMIMI",
            "mimi://xn--80ak6aa92e.example/rooms/a%2Fb",
            "mimi://provider/rooms/a-b_c.d~e",
        ] {
            assert!(MimiRoomUri::new(value).is_ok(), "{value}");
        }
        for value in [
            "mimi://MIMI.example.com/rooms/r",
            "mimi://mimi.example.com",
            "mimi://mimi.example.com/",
            "mimi://mimi.example.com/rooms/",
            "mimi://mimi.example.com//rooms",
            "mimi://mimi.example.com/rooms/r?x=1",
            "mimi://mimi.example.com/rooms/r#f",
            "mimi://user@mimi.example.com/rooms/r",
            "mimi://mimi.example.com:0443/rooms/r",
            "mimi://mimi.example.com:443/rooms/r",
            "mimi://mimi.example.com:70000/rooms/r",
            "mimi://mimi.example.com/rooms/./r",
            "mimi://mimi.example.com/rooms/../r",
            "mimi://mimi.example.com/rooms/a%2fb",
            "mimi://mimi.example.com/rooms/%41",
            "mimi://-bad.example/rooms/r",
        ] {
            assert!(MimiRoomUri::new(value).is_err(), "{value}");
        }
        let long = format!("mimi://mimi.example.com/{}", "a".repeat(500));
        assert!(long.len() > 512);
        assert!(MimiRoomUri::new(long).is_err());
    }

    #[test]
    fn non_empty_wire_strings_round_trip_as_strings() {
        const GROUP_ID: &str = "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4";
        let group_id = MlsGroupId::new(GROUP_ID).unwrap();
        assert_eq!(
            serde_json::to_string(&group_id).unwrap(),
            format!("\"{GROUP_ID}\"")
        );
        assert_eq!(
            serde_json::from_str::<MlsGroupId>(&format!("\"{GROUP_ID}\"")).unwrap(),
            group_id
        );
        // The pre-2218 reversible encoding and every other length fail closed.
        for rejected in [
            "",
            "Z3JvdXA",
            "YWs6cmVhbG06QWMxYUNLOGFRZG5rWUltdmRIM0RGanE0akRDUDE5OHBYWVdDR3pHdVZ5ajU",
            "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R",
            "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4=",
            "QjKOSorlqs3IquY7OikTUTy/Z0mMiL0X2mK4jAOT4R4",
        ] {
            assert!(MlsGroupId::new(rejected).is_err(), "{rejected}");
            assert!(
                serde_json::from_str::<MlsGroupId>(&format!("\"{rejected}\"")).is_err(),
                "{rejected}"
            );
        }
        let local_id = OpaqueLocalId::new("agent_pairing_request:request-1").unwrap();
        assert_eq!(
            serde_json::from_str::<OpaqueLocalId>(&serde_json::to_string(&local_id).unwrap())
                .unwrap(),
            local_id
        );
    }

    /// DID URL samples that MUST be accepted, matching
    /// `common-ids.schema.json#/$defs/did_url`.
    const DID_URL_ACCEPTED: &[&str] = &[
        "did:webvh:z6mkfixture:alice.example#device-1",
        "did:web:alice.example#key.1",
        "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
        "did:webvh:z6mkfixture:alice.example#ak:device:0198c4d2-af00-7000-8000-aabbccddeeff",
        "did:webvh:z6mkfixture:alice.example#ak_device_signing_v1",
        "did:webvh:example.test:orgs:org1#k1",
        "did:key2:abc#k",
        // The spec identifier class `[^\s#?]+` allows `/`; staying no stricter
        // than the schema is deliberate.
        "did:webvh:example.test/tenant1#k1",
    ];

    /// DID URL samples that MUST be rejected.
    const DID_URL_REJECTED: &[&str] = &[
        // Bare DIDs carry no verification-method fragment.
        "did:webvh:z6mkfixture:alice.example",
        "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
        // Query markers are outside the identifier class `[^\s#?]+`.
        "did:web:example.com?service=files",
        "did:web:example.com?service=files#key-1",
        // Empty fragment / empty identifier.
        "did:web:example.com#",
        "did:web:#key-1",
        // Missing or malformed scheme, method or method-specific identifier.
        "#key-1",
        "did:web#key-1",
        "did::abc#k",
        "did:WEB:example.com#key-1",
        "did:web-vh:example.com#key-1",
        "not-a-did",
        "",
        "did:",
        "ak:device:0198c4d2-af00-7000-8000-aabbccddeeff",
        "example.com#key-1",
        // Whitespace anywhere.
        "did:web:exa mple.com#key-1",
        "did:web:example.com#key 1",
        // A second `#` lands in the fragment and fails the fragment charset.
        "did:web:example.com#a#b",
        // Fragment charset is `[A-Za-z0-9._:-]`, stricter than the `[^\s]+` /
        // `[^\s#]+` spelled by some sibling schemas (registered spec gap).
        "did:web:example.com#key/1",
        "did:web:example.com#key%201",
    ];

    #[test]
    fn did_url_accepts_every_spec_conformant_sample() {
        for sample in DID_URL_ACCEPTED {
            let parsed =
                DidUrl::new(*sample).unwrap_or_else(|error| panic!("{sample:?} rejected: {error}"));
            assert_eq!(parsed.as_str(), *sample, "round-trip changed {sample:?}");
        }
    }

    #[test]
    fn did_url_rejects_every_non_conformant_sample() {
        for sample in DID_URL_REJECTED {
            assert!(
                DidUrl::new(*sample).is_err(),
                "{sample:?} must be rejected by DidUrl"
            );
        }
    }

    #[test]
    fn did_url_serde_round_trips_accepted_samples() {
        for sample in DID_URL_ACCEPTED {
            let encoded = format!("\"{sample}\"");
            let decoded = serde_json::from_str::<DidUrl>(&encoded)
                .unwrap_or_else(|error| panic!("{sample:?} failed to deserialize: {error}"));
            assert_eq!(decoded.as_str(), *sample);
            assert_eq!(
                serde_json::to_string(&decoded).unwrap(),
                encoded,
                "serialization changed {sample:?}"
            );
        }
    }

    #[test]
    fn did_url_serde_rejects_non_conformant_samples() {
        for sample in DID_URL_REJECTED {
            let encoded = format!("\"{sample}\"");
            assert!(
                serde_json::from_str::<DidUrl>(&encoded).is_err(),
                "{sample:?} must fail to deserialize"
            );
        }
    }

    #[test]
    fn did_and_did_url_value_domains_are_disjoint() {
        use arkret_identifiers::Did;

        // Every accepted DID URL carries a fragment, so it is never a bare DID.
        for sample in DID_URL_ACCEPTED {
            assert!(
                DidUrl::new(*sample).is_ok(),
                "{sample:?} must be a valid DID URL"
            );
            assert!(
                Did::new(*sample).is_err(),
                "{sample:?} must not be a valid DID"
            );
        }

        // Every bare DID is rejected by `DidUrl` for lack of a fragment.
        const BARE_DIDS: &[&str] = &[
            "did:web:x",
            "did:webvh:z6mkfixture:alice.example",
            "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
            "did:webvh:example.test:orgs:org1",
            "did:webvh:example.test:tenant1",
        ];
        for sample in BARE_DIDS {
            assert!(Did::new(*sample).is_ok(), "{sample:?} must be a valid DID");
            assert!(
                DidUrl::new(*sample).is_err(),
                "{sample:?} must not be a valid DID URL"
            );
        }

        // The two headline cases, spelled out.
        assert!(Did::new("did:web:x#key-1").is_err());
        assert!(DidUrl::new("did:web:x#key-1").is_ok());
        assert!(Did::new("did:web:x").is_ok());
        assert!(DidUrl::new("did:web:x").is_err());
    }

    // The owned operands are the point: this case exists to exercise the
    // `DidUrl`/`String` `PartialEq` impls in both directions. Taking clippy's
    // "compare against the borrow instead" advice would silently collapse each
    // of those two lines into a duplicate of the `&str` case above it and drop
    // the impl from coverage.
    #[allow(clippy::cmp_owned)]
    #[test]
    fn did_url_compares_against_string_types_in_both_directions() {
        let did_url = DidUrl::new("did:webvh:z6mkfixture:alice.example#device-1").unwrap();
        let owned = String::from("did:webvh:z6mkfixture:alice.example#device-1");
        let other = "did:webvh:z6mkfixture:alice.example#device-2";

        // DidUrl on the left.
        assert!(did_url == *"did:webvh:z6mkfixture:alice.example#device-1");
        assert!(did_url == "did:webvh:z6mkfixture:alice.example#device-1");
        assert!(did_url == owned);
        assert!(did_url != *other);
        assert!(did_url != other);
        assert!(did_url != String::from(other));

        // DidUrl on the right.
        assert!(*"did:webvh:z6mkfixture:alice.example#device-1" == did_url);
        assert!("did:webvh:z6mkfixture:alice.example#device-1" == did_url);
        assert!(owned == did_url);
        assert!(*other != did_url);
        assert!(other != did_url);
        assert!(String::from(other) != did_url);
    }
}
