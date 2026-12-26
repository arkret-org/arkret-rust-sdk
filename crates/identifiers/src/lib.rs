//! Validated Arkret v1 identifiers.
//!
//! The types in this crate are the protocol boundary for DIDs, object IDs,
//! content hashes, cursors and HLC values. Constructors and Serde decoding both
//! validate their input so malformed wire identifiers fail at the edge.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

pub mod generated {
    pub mod digest_suite_codes;
    pub mod protocol_time_tolerances;
}

pub use generated::digest_suite_codes::DigestSuiteCode;
pub use generated::protocol_time_tolerances::{
    CLOCK_TIERS, ClockTier, ClockTierDescriptor, ProtocolTimeToleranceDescriptor,
    ProtocolTimeToleranceDirection, ProtocolTimeToleranceScenario,
    ProtocolTimeToleranceScenarioDescriptor, clock_tier, clock_tier_descriptor,
    protocol_time_tolerance, protocol_time_tolerance_scenario,
    protocol_time_tolerance_scenario_descriptor,
};

mod protocol_clock;

impl ProtocolTimeToleranceScenarioDescriptor {
    /// Registry-selected tolerance magnitude for this scenario.
    pub fn tolerance_ms(self) -> i64 {
        if self.direction == ProtocolTimeToleranceDirection::NotAfterCut {
            return 0;
        }
        protocol_time_tolerance(self.tolerance_id)
            .expect("generated scenario references a generated tolerance")
            .value_ms
    }

    /// Whether a timestamp this many milliseconds after verification time is
    /// accepted. Equality at the registered bound is accepted.
    pub fn accepts_future_offset_ms(self, offset_ms: i64) -> bool {
        self.direction != ProtocolTimeToleranceDirection::NotApplicable
            && (offset_ms <= 0
                || (self.direction != ProtocolTimeToleranceDirection::PastOnly
                    && offset_ms <= self.tolerance_ms()))
    }

    /// Signed clock difference (subject minus verifier), independent of TTL.
    pub fn accepts_signed_offset_ms(self, delta: i64) -> bool {
        let limit = self.tolerance_ms();
        match self.direction {
            ProtocolTimeToleranceDirection::NotApplicable => false,
            ProtocolTimeToleranceDirection::NotAfterCut => delta <= 0,
            ProtocolTimeToleranceDirection::FutureOnly => {
                delta <= limit
                    && self
                        .min_delta_ms
                        .is_none_or(|min| delta > min || (self.min_inclusive && delta == min))
            }
            ProtocolTimeToleranceDirection::PastOnly => (-limit..=0).contains(&delta),
            ProtocolTimeToleranceDirection::SymmetricTimestamp => (-limit..=limit).contains(&delta),
        }
    }

    /// Whether an expiry this many milliseconds before verification time is
    /// accepted. A future-only scenario has no past-expiry grace.
    pub fn accepts_past_expiry_offset_ms(self, offset_ms: i64) -> bool {
        offset_ms < 0
    }
}

pub type Result<T> = std::result::Result<T, IdentifierError>;

#[derive(Debug, Error)]
pub enum IdentifierError {
    #[error("invalid Arkret identifier: {0}")]
    InvalidId(String),

    #[error("identifier random generation failed: {0}")]
    Random(String),

    /// Spec-level value violation carrying the wire reason-code message
    /// verbatim (e.g. `schema_violation: ...`, `hlc_hard_future_skew: ...`).
    /// Used by the HLC value helpers in [`crate::hlc`] so downstream error
    /// contracts keep the exact reason strings.
    #[error("{0}")]
    Protocol(String),
}

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident, $expect:expr $(, $validate:expr)?) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self> {
                let value = value.into();
                $( $validate(&value)?; )?
                if !$expect(&value) {
                    return Err(IdentifierError::InvalidId(value));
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

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl FromStr for $name {
            type Err = IdentifierError;

            fn from_str(value: &str) -> Result<Self> {
                Self::new(value)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(de::Error::custom)
            }
        }
    };
}

/// Like `id_type!` but for **pure uuidv7 typed ids** (`ak:<kind>:<uuidv7>`,
/// single prefix, no hash alternative). In addition to the string-newtype API
/// it exposes the at-rest bare-uuid form:
///
/// - [`uuid()`](#method.uuid) — the bare RFC 9562 UUIDv7 payload, the DB storage form. Wire /
///   `Display` / `as_str` keep the canonical `ak:<kind>:<uuid>` string, so the protocol surface is
///   unchanged.
/// - [`try_from_uuid()`](#method.try_from_uuid) — rebuild the typed id from a bare DB uuid + this
///   type's kind prefix.
///
/// Hash-bearing kinds (`BlobRef`, `Hash`), `LocalOperationId`, DIDs,
/// cursors and `trust_domain` MUST stay on plain `id_type!` — they have no
/// bare-uuid form.
/// Database mappings are deliberately type-specific: the optional `diesel`
/// feature currently maps [`DidCoreId`] to PostgreSQL `text`; it does not
/// implicitly map these uuid-backed identifiers to PostgreSQL `uuid`.
/// `ak:realm:` is not declared here because it uses the derivation-tagged
/// 33-byte Realm token rather than a UUID.
///
/// Every Realm, including a Principal Control Realm, is event-derived:
/// `realm_id = retype(genesis event_id)`. The id therefore self-certifies
/// against the genesis Event and has no DID-subject-derived branch.
/// RFC 9562 version nibble for producer-allocated typed ids (UUIDv7).
pub const UUID_VERSION_PRODUCER_ALLOCATED: u8 = b'7';
pub const UUID_VERSION_ISSUER_ALLOCATED: u8 = b'7';

macro_rules! uuid_id_type {
    ($name:ident, $prefix:literal, $version:expr) => {
        id_type!($name, |value: &str| is_strict_typed_id(
            value, $prefix, $version
        ));

        impl $name {
            /// The `ak:<kind>:` wire prefix this id-kind validates against.
            pub const KIND_PREFIX: &'static str = $prefix;

            /// Mint a canonical typed UUIDv7 identifier from an explicit
            /// observed Unix millisecond timestamp.
            ///
            /// The timestamp is supplied by the platform boundary, while the
            /// SDK owns the RFC 9562 layout, randomness and same-millisecond
            /// monotonic counter. If the observed clock moves backward, the
            /// encoded time stays at or after the last generated id. Callers
            /// therefore cannot accidentally mint
            /// this identifier with another kind's prefix or depend on an
            /// unsupported target clock.
            pub fn new_v7_at(unix_ms: u64) -> Self {
                Self(format!("{}{}", $prefix, uuid_v7_at(unix_ms)))
            }

            /// Bare RFC 9562 UUIDv7 payload — the database at-rest form.
            /// Infallible: construction already validated the canonical
            /// `ak:<kind>:<uuidv7>` shape.
            pub fn uuid(&self) -> uuid::Uuid {
                uuid::Uuid::parse_str(&self.0[$prefix.len()..])
                    .expect("validated typed id carries a canonical uuidv7 payload")
            }

            /// Rebuild the canonical typed id from a bare DB uuid + this
            /// kind's prefix. Used at the persistence read boundary.
            pub fn try_from_uuid(value: uuid::Uuid) -> Result<Self> {
                Self::new(format!("{}{}", $prefix, value))
            }
        }
    };
}

/// Event and Event-derived token headers reserve the high nibble as zero. Realm
/// tokens reuse that position for their derivation class, which is what makes a
/// class-zero Collaboration Realm a byte-for-byte retype of its create Event.
pub const EVENT_RESERVED_HIGH_NIBBLE: u8 = 0x0;
const IDENTITY_HEADER_HIGH_NIBBLE_SHIFT: u8 = 4;
const DIGEST_SUITE_LOW_NIBBLE_MASK: u8 = 0x0F;

fn event_digest_suite_from_header(header: u8) -> Result<DigestSuiteCode> {
    let reserved = header >> IDENTITY_HEADER_HIGH_NIBBLE_SHIFT;
    if reserved != EVENT_RESERVED_HIGH_NIBBLE {
        return Err(IdentifierError::Protocol(format!(
            "schema_violation: Event reserved header nibble must be zero, got 0x{reserved:x}"
        )));
    }
    let suite = header & DIGEST_SUITE_LOW_NIBBLE_MASK;
    if suite != DigestSuiteCode::Sha256.as_u8() {
        return Err(IdentifierError::Protocol(format!(
            "unsupported_digest_algorithm: Event token suite code 0x{suite:02x}"
        )));
    }
    Ok(DigestSuiteCode::Sha256)
}

/// Parsed form of an [`EventId`]'s complete cryptographic identity.
///
/// This is a database/codec helper only: it maps one-to-one with `EventId`
/// and does not define a stronger identity tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventIdentityKey {
    suite: DigestSuiteCode,
    digest: [u8; 32],
}

impl EventIdentityKey {
    pub fn from_event_id(value: &EventId) -> Self {
        Self::new(value.digest_suite_code(), value.digest_bytes())
    }

    pub const fn new(suite: DigestSuiteCode, digest: [u8; 32]) -> Self {
        assert!(
            matches!(suite, DigestSuiteCode::Sha256),
            "v1 Event identity is fixed to SHA-256"
        );
        Self { suite, digest }
    }

    pub const fn suite(self) -> DigestSuiteCode {
        self.suite
    }

    pub const fn digest(self) -> [u8; 32] {
        self.digest
    }

    pub fn event_id(self) -> EventId {
        EventId::from_identity(self)
    }
}

/// Render the 33-byte create-Event token under a typed `ak:<kind>:` prefix.
///
/// Every Event-derived id kind shares this one encoder so a storage or
/// transport boundary that has to round-trip a raw token never grows a second
/// spelling of the wire form.
pub fn encode_digest_token(prefix: &str, bytes: [u8; 33]) -> String {
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub fn encode_event_token(prefix: &str, bytes: [u8; 33]) -> String {
    encode_digest_token(prefix, bytes)
}

/// Recover the 33-byte token from a typed Event-derived id.
///
/// Returns `None` unless `value` carries `prefix`, decodes to exactly 33
/// octets, re-encodes byte-for-byte to the same canonical unpadded Base64URL
/// spelling, and leads with an active v1 digest suite code whose high nibble is
/// zero.
pub fn decode_digest_token(value: &str, prefix: &str) -> Option<[u8; 33]> {
    let bytes = decode_raw_digest_token(value, prefix)?;
    DigestSuiteCode::try_from(bytes[0]).ok()?;
    Some(bytes)
}

fn decode_raw_digest_token(value: &str, prefix: &str) -> Option<[u8; 33]> {
    let payload = value.strip_prefix(prefix)?;
    if payload.len() != 44
        || !payload
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let bytes: [u8; 33] = decoded.try_into().ok()?;
    // Require the unique canonical Base64URL-no-pad spelling.
    if URL_SAFE_NO_PAD.encode(bytes) != payload {
        return None;
    }
    Some(bytes)
}

pub fn decode_event_token(value: &str, prefix: &str) -> Option<[u8; 33]> {
    let bytes = decode_digest_token(value, prefix)?;
    event_digest_suite_from_header(bytes[0]).ok()?;
    Some(bytes)
}

fn is_event_token_id(value: &str, prefix: &str) -> bool {
    decode_event_token(value, prefix).is_some()
}

fn validate_event_token(value: &str, prefix: &str) -> Result<()> {
    let bytes = decode_raw_digest_token(value, prefix).ok_or_else(|| {
        IdentifierError::Protocol(format!(
            "schema_violation: invalid Event token encoding: {value}"
        ))
    })?;
    event_digest_suite_from_header(bytes[0])?;
    Ok(())
}

macro_rules! event_token_id_type {
    ($name:ident, $prefix:literal) => {
        id_type!(
            $name,
            |value: &str| is_event_token_id(value, $prefix),
            |value: &str| validate_event_token(value, $prefix)
        );

        impl $name {
            pub const KIND_PREFIX: &'static str = $prefix;

            /// Retype a create Event identity without changing its 33-byte token.
            pub fn from_event_id(event_id: &EventId) -> Self {
                Self(encode_event_token($prefix, event_id.token_bytes()))
            }

            pub fn token_bytes(&self) -> [u8; 33] {
                decode_event_token(&self.0, $prefix)
                    .expect("validated Event-derived id carries a canonical token")
            }

            pub fn digest_suite_code(&self) -> DigestSuiteCode {
                event_digest_suite_from_header(self.token_bytes()[0])
                    .expect("validated Event-derived id carries an active suite code")
            }

            pub fn digest_bytes(&self) -> [u8; 32] {
                let bytes = self.token_bytes();
                let mut digest = [0_u8; 32];
                digest.copy_from_slice(&bytes[1..]);
                digest
            }
        }
    };
}

macro_rules! declare_event_token_id_kinds {
    ($($name:ident, $prefix:literal;)*) => {
        $(event_token_id_type!($name, $prefix);)*

        /// Every typed id whose payload is the create Event's 33-byte token.
        pub const DECLARED_EVENT_TOKEN_ID_KIND_PREFIXES: &[&str] = &[$($prefix),*];
    };
}

/// Declare every pure-uuidv7 typed id in one block so the crate can also
/// publish the set of `ak:<kind>:` prefixes it actually implements.
///
/// Individual [`uuid_id_type!`] calls cannot be enumerated after expansion —
/// `KIND_PREFIX` is an inherent associated const with no registry behind it —
/// so the spec-coverage constants in `arkret-schema` had to repeat the kind
/// list as hand-written strings. That copy silently fell five kinds behind the
/// registry (`invite_locator`, `message_stream`, `sidecar`).
/// [`DECLARED_UUID_ID_KIND_PREFIXES`]
/// closes that gap: it is derived from the same literals the types validate
/// against, so it cannot disagree with them.
///
/// Hash-bearing, hybrid and special-form kinds stay on plain `id_type!` and
/// are deliberately absent from this block — they have no `ak:<kind>:<uuidv7>`
/// wire form and the spec lists them under `special_forms`.
macro_rules! declare_uuid_id_kinds {
    ($($name:ident, $prefix:literal, $version:expr;)*) => {
        $(uuid_id_type!($name, $prefix, $version);)*

        /// Every `ak:<kind>:` prefix this crate ships a typed uuidv7 id for.
        ///
        /// Sorted by declaration, deduplicated by construction (two types
        /// cannot share a prefix without one of them failing to validate the
        /// other's values). Cross-checked against the spec
        /// `id-kind-registry.json` by `arkret-schema`.
        pub const DECLARED_UUID_ID_KIND_PREFIXES: &[&str] = &[$($prefix),*];
    };
}

/// Declare every **special-form** id kind in one block, so the crate can also
/// publish the set of `special_forms` kinds it actually implements.
///
/// Special forms are the spec `id-kind-registry.json` `special_forms` rows:
/// `ak:<kind>:` identifiers whose payload is *not* a UUIDv7 — content digests,
/// opaque base64url tokens, or externally scoped identities. Each therefore
/// keeps its own validator instead of sharing one like
/// [`declare_uuid_id_kinds!`].
///
/// What the two blocks share is the reason they exist. `arkret-schema`'s
/// `SUPPORTED_SPECIAL_FORM_ID_KINDS` was a hand-written list with nothing behind
/// it, and it claimed four kinds this crate shipped no type for (`mls`,
/// `pseudonym`, `plan`, `service_registration_receipt`) — the mirror image of the
/// uuid-side gap, where types existed the list had never picked up.
/// [`DECLARED_SPECIAL_FORM_ID_KINDS`] is derived from the same declarations the
/// types are generated from, so neither direction can drift unnoticed.
///
/// Identifiers that are not registry `special_forms` rows stay on plain
/// `id_type!`: [`Did`], [`Hash`] (a bare `<algo>:<hex>` digest with no `ak:`
/// prefix), [`LocalOperationId`] (a local draft handle)
/// and [`DeviceMessageTransactionId`] (a payload field charset, not an id
/// kind).
macro_rules! declare_special_form_id_kinds {
    ($($name:ident, $kind:literal, $expect:expr;)*) => {
        $(
            id_type!($name, $expect);

            impl $name {
                /// The `special_forms` registry `kind` this type implements.
                pub const ID_KIND: &'static str = $kind;
            }
        )*

        /// Every `special_forms` kind this crate ships a validated type for.
        ///
        /// Cross-checked against the spec `id-kind-registry.json` and
        /// `arkret_schema::SUPPORTED_SPECIAL_FORM_ID_KINDS` by
        /// `arkret-schema`'s `id_kind_coverage` test.
        pub const DECLARED_SPECIAL_FORM_ID_KINDS: &[&str] = &[DidCoreId::ID_KIND, $($kind),*];
    };
}

/// The sole v1 Realm derivation class. The high nibble is reserved zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RealmDerivationClass {
    EventDerived = 0x0,
}

impl TryFrom<u8> for RealmDerivationClass {
    type Error = IdentifierError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x0 => Ok(Self::EventDerived),
            _ => Err(IdentifierError::InvalidId(format!(
                "Realm token reserved high nibble must be zero, got 0x{value:x}"
            ))),
        }
    }
}

/// Typed id prefixes whose ids are derived from a create Event rather than
/// minted, per the spec `id-kind-registry.json` `id_form` column.
pub const EVENT_DERIVED_ID_KIND_PREFIXES: &[&str] = &[
    "ak:actor_profile:",
    "ak:call:",
    "ak:event:",
    "ak:grant:",
    "ak:invite:",
    "ak:message:",
    "ak:realm:",
    "ak:realm_invite_link:",
    "ak:relation:",
    "ak:space:",
    "ak:strand:",
];

static UUID_V7_CONTEXT: std::sync::Mutex<uuid::ContextV7> =
    std::sync::Mutex::new(uuid::ContextV7::new());

/// Generate a bare RFC 9562 UUIDv7 from an explicit observed platform time.
///
/// This is the only untyped generation primitive exposed by the SDK. Protocol
/// identifiers should use their concrete `new_v7_at` constructor instead;
/// this function exists for opaque non-protocol correlation values that still
/// require UUIDv7 ordering. The shared context preserves monotonicity across a
/// clock rollback, so the encoded timestamp may be later than `unix_ms` but is
/// never moved backward relative to an id already minted in this process.
pub fn uuid_v7_at(unix_ms: u64) -> uuid::Uuid {
    let seconds = unix_ms / 1_000;
    let subsec_nanos = ((unix_ms % 1_000) * 1_000_000) as u32;
    let context = UUID_V7_CONTEXT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    uuid::Uuid::new_v7(uuid::Timestamp::from_unix(&*context, seconds, subsec_nanos))
}

fn platform_unix_ms() -> u64 {
    use web_time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Validate the canonical lowercase UUID form required by the identifier profile.
/// A zero version selector denotes an event-derived UUIDv8. Other selectors
/// are the ASCII version nibble required by the caller.
pub fn is_lowercase_typed_uuid(value: &str, version_nibble: u8) -> bool {
    let bytes = value.as_bytes();
    let version = if version_nibble == 0 {
        b'8'
    } else {
        version_nibble
    };
    bytes.len() == 36
        && bytes[14] == version
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

id_type!(
    #[cfg_attr(
        feature = "diesel",
        derive(diesel::expression::AsExpression, diesel::deserialize::FromSqlRow)
    )]
    #[cfg_attr(feature = "diesel", diesel(sql_type = diesel::sql_types::Text))]
    /// Stable DID-derived identity core used for subject equality, historical
    /// attribution, identity references, membership indexes, and the identity
    /// component of business hash preimages.
    ///
    /// This is not a resolvable DID and must never be used as registration or
    /// resolution input. It answers only "who" and is not, by itself, an
    /// authorization proof; authorization must bind the applicable PCR,
    /// registration, MLS, service, or Agent authority lineage.
    ///
    /// With feature `diesel`, this type binds to and reads from PostgreSQL
    /// `text`. Database reads pass through the same authoritative validation as
    /// [`DidCoreId::new`] and therefore reject malformed stored values.
    DidCoreId,
    is_core_id
);

/// Canonical HTTP(S) Web Origin. Wire construction requires the already
/// canonical origin tuple: lowercase scheme/host, no trailing slash, no
/// explicit default port, and no userinfo, path, query, or fragment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "diesel",
    derive(diesel::expression::AsExpression, diesel::deserialize::FromSqlRow)
)]
#[cfg_attr(feature = "diesel", diesel(sql_type = diesel::sql_types::Text))]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct WebOrigin(String);

impl WebOrigin {
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let value = value.as_ref();
        let parsed =
            url::Url::parse(value).map_err(|_| IdentifierError::InvalidId(value.to_owned()))?;
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(IdentifierError::InvalidId(value.to_owned()));
        }
        let canonical = parsed.origin().ascii_serialization();
        if canonical == "null" || value != canonical {
            return Err(IdentifierError::InvalidId(value.to_owned()));
        }
        Ok(Self(canonical))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for WebOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for WebOrigin {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for WebOrigin {
    type Err = IdentifierError;

    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl Serialize for WebOrigin {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for WebOrigin {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

#[cfg(feature = "diesel")]
mod diesel_support;

/// Macro support for [`impl_text_identifier_sql!`]. The module itself stays
/// private: `arkret-wire` glob-re-exports this crate and declares its own
/// `diesel_support`, so a public module of that name would shadow the
/// re-export.
#[cfg(feature = "diesel")]
#[doc(hidden)]
pub use diesel_support::parse_text_identifier as __parse_text_identifier;

id_type!(
    /// Canonical resolvable bare DID used only at registration, resolution,
    /// proof verification-method, and method-evidence boundaries.
    ///
    /// It may legitimately change as resolution state evolves. It must not be
    /// used for subject equality and is not, by itself, a business authority.
    Did,
    is_did
);

// Protocol object IDs use typed prefixes with canonical RFC 9562 UUIDv7
// payloads. Pure-uuid kinds go through `declare_uuid_id_kinds!` so they
// persist as native `uuid` columns (bare) while keeping the
// `ak:<kind>:<uuid>` wire form — and so the prefix set stays enumerable.
//
// Every entry here MUST have an active `id_kinds` row in the spec
// `registry/id-kind-registry.json`; `arkret-schema` fails closed in both
// directions.
declare_uuid_id_kinds! {
    // Agent auxiliary typed ids.
    // `agent_id` business references use the stable `DidCoreId`; full Agent
    // DIDs remain confined to registration and method-resolution evidence.
    // RTC call participant id (id-kind-registry kind `rtc_participant`).
    RtcParticipantId, "ak:rtc_participant:", UUID_VERSION_PRODUCER_ALLOCATED;
    // Key-backup hardening (B-C) typed ids.
    BackupSeriesId, "ak:backup_series:", UUID_VERSION_PRODUCER_ALLOCATED;
    RecoverySessionId, "ak:recovery_session:", UUID_VERSION_PRODUCER_ALLOCATED;
    AppletId, "ak:applet:", UUID_VERSION_PRODUCER_ALLOCATED;
    BackupId, "ak:backup:", UUID_VERSION_PRODUCER_ALLOCATED;
    BlockId, "ak:block:", UUID_VERSION_PRODUCER_ALLOCATED;
    ConsentId, "ak:consent:", UUID_VERSION_PRODUCER_ALLOCATED;
    DeviceMessageId, "ak:device_message:", UUID_VERSION_PRODUCER_ALLOCATED;
    DevicePairingRequestId, "ak:device_pairing_request:", UUID_VERSION_ISSUER_ALLOCATED;
    MessageStreamId, "ak:message_stream:", UUID_VERSION_PRODUCER_ALLOCATED;
    InviteLocatorId, "ak:invite_locator:", UUID_VERSION_PRODUCER_ALLOCATED;
    DeviceId, "ak:device:", UUID_VERSION_PRODUCER_ALLOCATED;
    RuntimeInstallationId, "ak:runtime_installation:", UUID_VERSION_PRODUCER_ALLOCATED;
    PolicyId, "ak:policy:", UUID_VERSION_PRODUCER_ALLOCATED;
    ReceiptId, "ak:receipt:", UUID_VERSION_PRODUCER_ALLOCATED;
    RequestId, "ak:request:", UUID_VERSION_PRODUCER_ALLOCATED;
    ScheduledSendId, "ak:scheduled_send:", UUID_VERSION_PRODUCER_ALLOCATED;
    MlsWelcomeDeliveryId, "ak:mls_welcome_delivery:", UUID_VERSION_PRODUCER_ALLOCATED;
    KeypackageClaimId, "ak:keypackage_claim:", UUID_VERSION_PRODUCER_ALLOCATED;
    TransactionId, "ak:transaction:", UUID_VERSION_PRODUCER_ALLOCATED;
}

declare_event_token_id_kinds! {
    ActorProfileId, "ak:actor_profile:";
    CallId, "ak:call:";
    EventId, "ak:event:";
    BotId, "ak:bot:";
    GhostId, "ak:ghost:";
    GrantId, "ak:grant:";
    InviteId, "ak:invite:";
    RealmInviteLinkId, "ak:realm_invite_link:";
    MessageId, "ak:message:";
    RelationId, "ak:relation:";
    SpaceId, "ak:space:";
    StrandId, "ak:strand:";
}

id_type!(NotificationProjectionId, |value: &str| {
    decode_digest_token(value, NotificationProjectionId::KIND_PREFIX)
        .is_some_and(|token| token[0] == DigestSuiteCode::Sha256.as_u8())
});

id_type!(AccountStatusRecordId, |value: &str| {
    decode_account_status_record_token(value).is_some()
});

id_type!(
    /// Stable capture-segment handle shared by recording and transcript selectors.
    CallRecordingId,
    |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    }
);

id_type!(WidgetTokenId, |value: &str| is_strict_typed_id(
    value,
    "ak:widget_token:",
    UUID_VERSION_ISSUER_ALLOCATED
));

impl WidgetTokenId {
    pub const KIND_PREFIX: &'static str = "ak:widget_token:";
}

id_type!(SessionGrantId, |value: &str| is_strict_typed_id(
    value,
    "ak:session_grant:",
    UUID_VERSION_ISSUER_ALLOCATED
));

macro_rules! suite_tagged_content_id_type {
    ($name:ident, $prefix:literal) => {
        id_type!($name, |value: &str| decode_digest_token(value, $prefix)
            .is_some_and(|token| token[0] == DigestSuiteCode::Sha256.as_u8()));

        impl $name {
            pub const KIND_PREFIX: &'static str = $prefix;

            pub fn from_digest(digest: [u8; 32]) -> Self {
                let mut token = [0_u8; 33];
                token[0] = DigestSuiteCode::Sha256.as_u8();
                token[1..].copy_from_slice(&digest);
                Self(encode_digest_token(Self::KIND_PREFIX, token))
            }

            pub fn digest_bytes(&self) -> [u8; 32] {
                let token = decode_digest_token(&self.0, Self::KIND_PREFIX)
                    .expect("validated content id carries a canonical digest token");
                let mut digest = [0_u8; 32];
                digest.copy_from_slice(&token[1..]);
                digest
            }
        }
    };
}

suite_tagged_content_id_type!(StreamCommitId, "ak:stream_commit:");
suite_tagged_content_id_type!(RealmAuthorityHandoffId, "ak:realm_authority_handoff:");
suite_tagged_content_id_type!(RealmSnapshotId, "ak:realm_snapshot:");

fn decode_realm_token(value: &str) -> Option<[u8; 33]> {
    let payload = value.strip_prefix("ak:realm:")?;
    if payload.len() != 44
        || !payload
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let bytes: [u8; 33] = decoded.try_into().ok()?;
    if URL_SAFE_NO_PAD.encode(bytes) != payload {
        return None;
    }
    RealmDerivationClass::try_from(bytes[0] >> IDENTITY_HEADER_HIGH_NIBBLE_SHIFT).ok()?;
    let suite = DigestSuiteCode::try_from(bytes[0] & DIGEST_SUITE_LOW_NIBBLE_MASK).ok()?;
    if suite != DigestSuiteCode::Sha256 {
        return None;
    }
    Some(bytes)
}

fn is_realm_id(value: &str) -> bool {
    decode_realm_token(value).is_some()
}

id_type!(RealmId, is_realm_id);

impl RealmId {
    pub const KIND_PREFIX: &'static str = "ak:realm:";

    pub fn from_event_id(event_id: &EventId) -> Self {
        assert_eq!(
            event_id.digest_suite_code(),
            DigestSuiteCode::Sha256,
            "v1 Realm identity is fixed to SHA-256"
        );
        Self(encode_event_token(
            Self::KIND_PREFIX,
            event_id.token_bytes(),
        ))
    }

    pub fn token_bytes(&self) -> [u8; 33] {
        decode_realm_token(&self.0).expect("validated Realm id carries a canonical token")
    }

    pub fn digest_suite_code(&self) -> DigestSuiteCode {
        DigestSuiteCode::try_from(self.token_bytes()[0] & DIGEST_SUITE_LOW_NIBBLE_MASK)
            .expect("validated Realm id carries an active digest suite")
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        let token = self.token_bytes();
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&token[1..]);
        digest
    }

    /// Retype any Realm back to its genesis Event identity.
    pub fn event_id(&self) -> EventId {
        EventId::from_token_bytes(self.token_bytes())
            .expect("validated Realm id is a retyped genesis Event id")
    }
}

// Special-form id kinds (`special_forms` in the spec id-kind-registry). Every
// entry here MUST have an active `special_forms` row; `arkret-schema` fails
// closed in both directions, exactly as it does for the uuid block above.
//
// `mls` and `pseudonym` are deliberately absent: the registry marks both
// `profile_extension`, they are validated by the E2EE profile rather than by
// this crate, and the SDK ships no type for either. Declaring them was a false
// coverage claim, not a gap to fill.
/// Maximum size of the complete decoded Cursor body.
pub const CURSOR_MAX_BODY_BYTES: usize = 4096;
/// Maximum length of the unpadded Base64URL suffix of a Cursor.
pub const CURSOR_MAX_SUFFIX_LEN: usize = (CURSOR_MAX_BODY_BYTES * 8).div_ceil(6);

declare_special_form_id_kinds! {
    // Content-addressed 33-octet suite-tagged Blob bytes (`ak:blob:<44-char>`).
    BlobRef, "blob", is_blob_ref;
    Cursor, "cursor", |value: &str| value.strip_prefix("ak:cursor:").is_some_and(|token|
        (1..=CURSOR_MAX_SUFFIX_LEN).contains(&token.len()) && URL_SAFE_NO_PAD.decode(token).is_ok());
    OrganizationRegistrationChallengeId,
        "organization_registration_challenge",
        is_organization_registration_challenge_id;
    OrganizationRegistrationReceiptId,
        "organization_registration_receipt",
        is_organization_registration_receipt_id;
    ServiceRegistrationReceiptId,
        "service_registration_receipt",
        is_service_registration_receipt_id;
    // Deployment-scope replay-boundary identifier. The public name follows
    // the same kind-aligned convention as RealmId/EventId/DidCoreId.
    TrustDomainId, "trust_domain", is_trust_domain;
}

// Draft handles are local UUIDs. They have no protocol id-kind or prefix.
id_type!(LocalOperationId, |value: &str| is_strict_typed_id(
    value,
    "",
    UUID_VERSION_PRODUCER_ALLOCATED
));
impl LocalOperationId {
    pub fn new_v7_at(unix_ms: u64) -> Self {
        Self(uuid_v7_at(unix_ms).to_string())
    }
}

id_type!(DeviceMessageTransactionId, is_device_message_transaction_id);

id_type!(
    /// Canonical pairwise push pseudonym derived as the complete 32-octet
    /// HMAC-SHA256 output and encoded as an unpadded Base64URL typed ID.
    PushTargetId,
    is_push_target_id
);

// Bare `<algo>:<hex>` digest, e.g. an Event's `proof.event_digest` or another
// authenticated content commitment.
id_type!(Hash, is_hash);

id_type!(Sha256Digest, is_sha256_digest);

pub mod hlc;

#[cfg(test)]
mod tests;

mod session;
pub use session::*;
mod resources;
pub use resources::*;

mod validation;
pub use validation::*;
