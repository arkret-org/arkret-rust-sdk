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

/// Authority marker on the public membership reduction. The marker alone
/// grants no right to submit a compensation.
pub const MLS_JOIN_TIMEOUT_COMPENSATION_AUTHORITY_REF: &str =
    "ak.authority.mls_join_timeout_compensation.v1";

fn is_authorization_ref(value: &str) -> bool {
    value == crate::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1
        || value == crate::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1
        || value == crate::AuthoritySourceId::DIRECT_CONVERSATION_REPAIR_V1
        || value == OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF
        || value == MLS_JOIN_TIMEOUT_COMPENSATION_AUTHORITY_REF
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

#[cfg(test)]
mod tests;

mod identifiers;
pub use identifiers::*;
