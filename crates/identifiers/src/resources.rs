use super::*;

impl MessageId {
    /// Retype this Message token as its durable create Event identity.
    pub fn event_id(&self) -> EventId {
        EventId(encode_event_token("ak:event:", self.token_bytes()))
    }
}

impl BotId {
    pub fn event_id(&self) -> EventId {
        EventId(encode_event_token(EventId::KIND_PREFIX, self.token_bytes()))
    }
}

impl GhostId {
    /// Retype the Ghost token as its immutable creation Event identity.
    pub fn event_id(&self) -> EventId {
        EventId(encode_event_token(EventId::KIND_PREFIX, self.token_bytes()))
    }
}

impl InviteId {
    /// Retype this Invite token as the `ak.invite.create` Event identity it was
    /// derived from (`zh/models/common-fields.md` section 6.0).
    ///
    /// The `ak.component.invite.live_target.v1` slot stores the `ak:event:`
    /// spelling verbatim, so a release Event's `expected_revision` value must
    /// come through this retype rather than through the `ak:invite:` string a
    /// caller already holds. The two spellings share one 33-octet token and
    /// would otherwise compare unequal forever, leaking the slot.
    pub fn event_id(&self) -> EventId {
        EventId(encode_event_token(EventId::KIND_PREFIX, self.token_bytes()))
    }
}

impl RealmInviteLinkId {
    /// Retype the immutable creation Event identity.
    pub fn event_id(&self) -> EventId {
        EventId(encode_event_token(EventId::KIND_PREFIX, self.token_bytes()))
    }
}

impl EventId {
    /// Construct from the canonical binary token used by database/wire codecs.
    pub fn from_token_bytes(token: [u8; 33]) -> Result<Self> {
        event_digest_suite_from_header(token[0])?;
        Ok(Self(encode_event_token(Self::KIND_PREFIX, token)))
    }

    /// Encode the complete cryptographic identity as a zero reserved nibble,
    /// suite nibble, and full digest.
    pub fn from_identity(identity: EventIdentityKey) -> Self {
        let mut token = [0_u8; 33];
        token[0] = (EVENT_RESERVED_HIGH_NIBBLE << IDENTITY_HEADER_HIGH_NIBBLE_SHIFT)
            | identity.suite.as_u8();
        token[1..].copy_from_slice(&identity.digest);
        Self::from_token_bytes(token).expect("EventIdentityKey has an active suite code")
    }

    pub fn from_digest(suite: arkret_canonical::DigestSuite, digest: [u8; 32]) -> Self {
        assert_eq!(
            suite,
            arkret_canonical::DigestSuite::Sha256,
            "v1 Event identity is fixed to SHA-256"
        );
        Self::from_identity(EventIdentityKey::new(
            DigestSuiteCode::from_digest_suite(suite),
            digest,
        ))
    }

    /// Construct the Event identity represented by a validated full wire digest.
    pub fn from_event_digest(value: &Hash) -> Result<Self> {
        Ok(EventIdentityKey::from_event_digest(value)?.event_id())
    }

    pub fn identity_key(&self) -> EventIdentityKey {
        EventIdentityKey::from_event_id(self)
    }

    /// Recover the suite-bearing full Event digest losslessly encoded by this id.
    pub fn event_digest(&self) -> Hash {
        self.identity_key().event_digest()
    }
}

pub(super) fn is_blob_ref(value: &str) -> bool {
    value.strip_prefix("ak:blob:").is_some_and(is_hash)
}

/// `device-message.schema.json` to-device correlation coordinate:
/// `^[A-Za-z0-9._~=-]{1,128}$`.
///
/// This is a **different namespace** from [`TransactionId`], which is
/// `ak:transaction:<uuidv7>` and serves the `security-transaction.schema.json`
/// family. The two share a word, not a value space: `:` is outside the charset
/// above, so *every* `TransactionId` value violates this pattern. Typing the
/// device-message field as `TransactionId` would therefore make it impossible
/// to author conformant to-device content.
pub(super) fn is_device_message_transaction_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'=' | b'-')
        })
}

pub(super) fn is_push_target_id(value: &str) -> bool {
    const PREFIX: &str = "ak:pseudonym:push:";
    let Some(encoded) = value.strip_prefix(PREFIX) else {
        return false;
    };
    if encoded.len() != 43 {
        return false;
    }
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(encoded) else {
        return false;
    };
    decoded.len() == 32 && URL_SAFE_NO_PAD.encode(decoded) == encoded
}

pub(super) fn is_sha256_digest(value: &str) -> bool {
    value.starts_with("sha256:") && is_hash(value)
}

impl From<Sha256Digest> for Hash {
    fn from(value: Sha256Digest) -> Self {
        Self(value.0)
    }
}

impl TryFrom<Hash> for Sha256Digest {
    type Error = IdentifierError;
    fn try_from(value: Hash) -> Result<Self> {
        Self::new(value.0)
    }
}

impl PartialEq<Hash> for Sha256Digest {
    fn eq(&self, other: &Hash) -> bool {
        self.as_str() == other.as_str()
    }
}

impl PartialEq<Sha256Digest> for Hash {
    fn eq(&self, other: &Sha256Digest) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Hash {
    /// Parse the algorithm carried by this already validated typed digest.
    ///
    /// This does not establish a Realm's trusted live suite; callers may use
    /// it only when the digest itself is the authenticated selector or
    /// commitment being verified.
    pub fn digest_suite(&self) -> Result<arkret_canonical::DigestSuite> {
        let (algorithm, _) = self
            .as_str()
            .split_once(':')
            .ok_or_else(|| IdentifierError::InvalidId(self.as_str().to_owned()))?;
        arkret_canonical::canonical::digest_suite(algorithm)
            .map_err(|_| IdentifierError::InvalidId(self.as_str().to_owned()))
    }
}

impl EventIdentityKey {
    pub fn from_event_digest(value: &Hash) -> Result<Self> {
        let (suite, hex) = value
            .as_str()
            .split_once(':')
            .ok_or_else(|| IdentifierError::InvalidId(value.as_str().to_owned()))?;
        let suite = match suite {
            "sha256" => DigestSuiteCode::Sha256,
            _ => {
                return Err(IdentifierError::Protocol(
                    "unsupported_digest_algorithm: Event digest suite must be sha256".to_owned(),
                ));
            }
        };
        let mut digest = [0_u8; 32];
        for (index, octet) in digest.iter_mut().enumerate() {
            *octet = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| IdentifierError::InvalidId(value.as_str().to_owned()))?;
        }
        Ok(Self::new(suite, digest))
    }

    pub fn event_digest(self) -> Hash {
        let mut hex = String::with_capacity(64);
        for byte in self.digest {
            use std::fmt::Write as _;
            write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
        }
        Hash(format!("{}:{hex}", self.suite.as_str()))
    }
}

impl BlobRef {
    /// Verify stored bytes using the digest suite named by this reference.
    pub fn matches_bytes(&self, bytes: &[u8]) -> bool {
        let Some(digest) = self.as_str().strip_prefix("ak:blob:") else {
            return false;
        };
        let Some((suite, _)) = digest.split_once(':') else {
            return false;
        };
        arkret_canonical::canonical::digest_with_suite(suite, bytes)
            .is_ok_and(|actual| actual == digest)
    }

    /// Create a content-addressed `ak:blob:sha256:...` reference from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(format!("ak:blob:{}", sha256_digest(bytes)))
    }
}

pub(super) fn sha256_digest(bytes: &[u8]) -> String {
    arkret_canonical::canonical::sha256_digest(bytes)
}

impl Did {
    /// Return the DID method name.
    pub fn method(&self) -> &str {
        self.0
            .strip_prefix("did:")
            .and_then(|remainder| remainder.split_once(':').map(|(method, _)| method))
            .expect("DID constructed with method")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct Hlc(pub(super) String);

impl Hlc {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        Self::parse_parts(&value)?;
        Ok(Self(value))
    }

    pub fn validate(value: &str) -> Result<()> {
        Self::parse_parts(value).map(|_| ())
    }

    pub fn from_components(physical_ms: u64, logical: u32, node_id: &str) -> Result<Self> {
        if physical_ms > 0xffff_ffff_ffff
            || logical > 0xffff
            || node_id.len() != 8
            || !node_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(IdentifierError::InvalidId(format!(
                "{physical_ms:012x}-{logical:04x}-{node_id}"
            )));
        }
        Ok(Self(format!("{physical_ms:012x}-{logical:04x}-{node_id}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }

    pub(super) fn parse_parts(value: &str) -> Result<(u64, u64, &str)> {
        let mut parts = value.split('-');
        let unix_ms = parts
            .next()
            .ok_or_else(|| IdentifierError::InvalidId(value.to_owned()))
            .and_then(|part| parse_lower_hex(part, value))?;
        let logical = parts
            .next()
            .ok_or_else(|| IdentifierError::InvalidId(value.to_owned()))
            .and_then(|part| parse_lower_hex(part, value))?;
        let node = parts
            .next()
            .ok_or_else(|| IdentifierError::InvalidId(value.to_owned()))?;
        if parts.next().is_some()
            || value.len() != 26
            || value.as_bytes().get(12) != Some(&b'-')
            || value.as_bytes().get(17) != Some(&b'-')
            || node.is_empty()
            || node.len() != 8
            || !node
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(IdentifierError::InvalidId(value.to_owned()));
        }
        Ok((unix_ms, logical, node))
    }
}

impl fmt::Display for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Hlc {
    type Err = IdentifierError;

    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl PartialOrd for Hlc {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Hlc {
    fn cmp(&self, other: &Self) -> Ordering {
        let (self_ms, self_logical, self_node) =
            Self::parse_parts(&self.0).expect("HLC constructed with valid parts");
        let (other_ms, other_logical, other_node) =
            Self::parse_parts(&other.0).expect("HLC constructed with valid parts");
        (self_ms, self_logical, self_node).cmp(&(other_ms, other_logical, other_node))
    }
}

impl Serialize for Hlc {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Hlc {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

pub(super) fn parse_lower_hex(part: &str, original: &str) -> Result<u64> {
    if part.is_empty()
        || !matches!(part.len(), 4 | 8 | 12)
        || !part
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(IdentifierError::InvalidId(original.to_owned()));
    }
    u64::from_str_radix(part, 16).map_err(|_| IdentifierError::InvalidId(original.to_owned()))
}
