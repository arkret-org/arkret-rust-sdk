use super::*;

impl DidCoreId {
    pub const ID_KIND: &'static str = "did_core";
    /// Borrow this already-normalized identity core.
    ///
    /// This is a shape-neutral convenience for APIs that also accept projected
    /// DIDs; it performs no role or authority admission.
    pub const fn as_core_id(&self) -> &Self {
        self
    }
}

/// Project a canonical resolvable DID through the active v1 method adapter.
///
/// This deliberately implements only registry-active adapters. Generic code
/// must never manufacture a core id by prefix substitution.
pub fn project_did_to_core_id(did: &Did) -> Result<DidCoreId> {
    let value = did.as_str();
    if let Some(remainder) = value.strip_prefix("did:webvh:") {
        let scid = remainder
            .split_once(':')
            .map(|(scid, _)| scid)
            .filter(|scid| !scid.is_empty())
            .ok_or_else(|| IdentifierError::InvalidId(value.to_owned()))?;
        return DidCoreId::new(format!("ak:did_core:webvh:{scid}"));
    }
    if value.starts_with("did:web:") {
        let method_specific_id = value
            .strip_prefix("did:web:")
            .expect("checked did:web prefix");
        return DidCoreId::new(format!("ak:did_core:web:{method_specific_id}"));
    }
    if let Some(method_specific_id) = value.strip_prefix("did:key:") {
        return DidCoreId::new(format!("ak:did_core:key:{method_specific_id}"));
    }
    Err(IdentifierError::InvalidId(format!(
        "no active DID method adapter for {value}"
    )))
}

pub(super) fn decode_account_status_record_token(value: &str) -> Option<[u8; 33]> {
    let token = decode_digest_token(value, AccountStatusRecordId::KIND_PREFIX)?;
    (token[0] == DigestSuiteCode::Sha256.as_u8()).then_some(token)
}

impl NotificationProjectionId {
    pub const KIND_PREFIX: &'static str = "ak:notification_projection:";

    /// Encode all digest octets; this is neither a UUID nor an Event retype.
    pub fn from_projection_digest(digest: [u8; 32]) -> Self {
        let mut token = [0_u8; 33];
        token[0] = DigestSuiteCode::Sha256.as_u8();
        token[1..].copy_from_slice(&digest);
        Self(encode_digest_token(Self::KIND_PREFIX, token))
    }
}

impl AccountStatusRecordId {
    pub const KIND_PREFIX: &'static str = "ak:account_status_record:";

    pub fn from_record_digest(digest: [u8; 32]) -> Self {
        let mut token = [0_u8; 33];
        token[0] = DigestSuiteCode::Sha256.as_u8();
        token[1..].copy_from_slice(&digest);
        Self(encode_digest_token(Self::KIND_PREFIX, token))
    }

    pub fn record_digest(&self) -> [u8; 32] {
        let token = decode_account_status_record_token(&self.0)
            .expect("validated account-status record id carries a canonical digest token");
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&token[1..]);
        digest
    }
}

impl SessionGrantId {
    pub const KIND_PREFIX: &'static str = "ak:session_grant:";

    /// Allocate a record ID. Only its issuer ledger establishes authority.
    pub fn new_v7_at(unix_ms: u64) -> Self {
        Self(format!("{}{}", Self::KIND_PREFIX, uuid_v7_at(unix_ms)))
    }

    pub fn try_from_uuid(value: uuid::Uuid) -> Result<Self> {
        Self::new(format!("{}{}", Self::KIND_PREFIX, value))
    }

    pub fn uuid(&self) -> uuid::Uuid {
        uuid::Uuid::parse_str(&self.0[Self::KIND_PREFIX.len()..])
            .expect("validated issuer-allocated record ID contains a UUIDv7")
    }
}

/// Complete public identity of one immutable issuer-ledger record.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SessionGrantRef {
    pub issuer_id: DidCoreId,
    pub id: SessionGrantId,
}

impl SessionGrantRef {
    pub fn new(issuer_id: DidCoreId, id: SessionGrantId) -> Self {
        Self { issuer_id, id }
    }
}

/// Canonical opaque credential. Constructing it proves shape, never authority.
#[derive(
    Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(transparent)]
pub struct SessionGrantSecret(pub(super) String);

impl SessionGrantSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let valid = value.len() == 43
            && URL_SAFE_NO_PAD
                .decode(&value)
                .ok()
                .is_some_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == value);
        if !valid {
            return Err(IdentifierError::Protocol(
                "invalid opaque SessionGrant credential encoding".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl fmt::Debug for SessionGrantSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionGrantSecret(<redacted>)")
    }
}

impl AsRef<str> for SessionGrantSecret {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for SessionGrantSecret {
    type Err = IdentifierError;

    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for SessionGrantSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

pub const DECLARED_ISSUER_ALLOCATED_ID_KIND_PREFIXES: &[&str] = &[
    SessionGrantId::KIND_PREFIX,
    WidgetTokenId::KIND_PREFIX,
];

/// Identifiers whose wire payload is a complete registered suite byte plus
/// a 32-byte digest, with authority distinct from Event-derived identities.
pub const DECLARED_SUITE_TAGGED_FULL_DIGEST_ID_KIND_PREFIXES: &[&str] = &[
    AccountStatusRecordId::KIND_PREFIX,
    NotificationProjectionId::KIND_PREFIX,
    StreamCommitId::KIND_PREFIX,
    RealmAuthorityHandoffId::KIND_PREFIX,
    RealmSnapshotId::KIND_PREFIX,
];
