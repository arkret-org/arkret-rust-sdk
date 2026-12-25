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
    decode_digest_token(value, BlobRef::KIND_PREFIX).is_some()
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
    value
        .strip_prefix("ak:pseudonym:push:")
        .is_some_and(is_canonical_base64url_32)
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
    pub const KIND_PREFIX: &'static str = "ak:blob:";

    /// Encode an explicit registered digest suite and 32-octet digest as a
    /// canonical 33-octet `ak:blob:<44-char>` reference.
    pub fn from_digest(suite: arkret_canonical::DigestSuite, digest: [u8; 32]) -> Self {
        let code = match suite {
            arkret_canonical::DigestSuite::Sha256 => DigestSuiteCode::Sha256,
            arkret_canonical::DigestSuite::Blake3 => DigestSuiteCode::Blake3,
        };
        Self::from_suite_and_digest(code, digest)
    }

    /// Encode an explicit registered digest suite code and 32-octet digest as a
    /// canonical 33-octet `ak:blob:<44-char>` reference.
    pub fn from_suite_and_digest(suite: DigestSuiteCode, digest: [u8; 32]) -> Self {
        let mut token = [0_u8; 33];
        token[0] = suite.as_u8();
        token[1..].copy_from_slice(&digest);
        Self(encode_digest_token(Self::KIND_PREFIX, token))
    }

    /// Encode a raw 32-octet SHA-256 digest as `ak:blob:<44-char>`.
    pub fn from_sha256(digest: [u8; 32]) -> Self {
        Self::from_suite_and_digest(DigestSuiteCode::Sha256, digest)
    }

    /// Encode a raw 32-octet BLAKE3 digest as `ak:blob:<44-char>`.
    pub fn from_blake3(digest: [u8; 32]) -> Self {
        Self::from_suite_and_digest(DigestSuiteCode::Blake3, digest)
    }

    /// Hash raw bytes under `suite` and encode the resulting `BlobRef`.
    pub fn from_bytes_with_suite(suite: DigestSuiteCode, bytes: &[u8]) -> Self {
        let digest = arkret_canonical::canonical::digest_bytes(suite.digest_suite(), bytes);
        Self::from_suite_and_digest(suite, digest)
    }

    /// Create a content-addressed SHA-256 `ak:blob:<44-char>` reference from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self::from_bytes_with_suite(DigestSuiteCode::Sha256, bytes)
    }

    /// Create a content-addressed BLAKE3 `ak:blob:<44-char>` reference from raw bytes.
    pub fn from_blake3_bytes(bytes: &[u8]) -> Self {
        Self::from_bytes_with_suite(DigestSuiteCode::Blake3, bytes)
    }

    /// Convert a validated `<suite>:<64-hex>` [`Hash`] into its 33-octet `BlobRef`.
    pub fn from_content_digest(value: &Hash) -> Result<Self> {
        let (suite_name, hex) = value
            .as_str()
            .split_once(':')
            .ok_or_else(|| IdentifierError::InvalidId(value.as_str().to_owned()))?;
        let suite = match suite_name {
            "sha256" => DigestSuiteCode::Sha256,
            "blake3" => DigestSuiteCode::Blake3,
            _ => return Err(IdentifierError::InvalidId(value.as_str().to_owned())),
        };
        let mut digest = [0_u8; 32];
        for (index, octet) in digest.iter_mut().enumerate() {
            *octet = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| IdentifierError::InvalidId(value.as_str().to_owned()))?;
        }
        Ok(Self::from_suite_and_digest(suite, digest))
    }

    /// Return the decoded 33-octet `suite_code || digest` payload.
    pub fn token_bytes(&self) -> [u8; 33] {
        decode_digest_token(&self.0, Self::KIND_PREFIX)
            .expect("validated BlobRef carries a canonical 33-octet digest token")
    }

    /// Extract the validated digest suite code and 32-octet digest.
    pub fn suite_and_digest(&self) -> (DigestSuiteCode, [u8; 32]) {
        let token = self.token_bytes();
        let suite = DigestSuiteCode::try_from(token[0])
            .expect("validated BlobRef carries an active digest suite code");
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&token[1..]);
        (suite, digest)
    }

    pub fn digest_suite_code(&self) -> DigestSuiteCode {
        self.suite_and_digest().0
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        self.suite_and_digest().1
    }

    /// Render the carried digest in `<suite>:<64-lowercase-hex>` wire form.
    pub fn content_digest(&self) -> Hash {
        let (suite, digest) = self.suite_and_digest();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
        }
        Hash(format!("{}:{hex}", suite.as_str()))
    }

    /// Verify stored bytes using the digest suite carried by this reference.
    pub fn matches_bytes(&self, bytes: &[u8]) -> bool {
        let (suite, expected) = self.suite_and_digest();
        arkret_canonical::canonical::digest_bytes(suite.digest_suite(), bytes) == expected
    }
}

impl OrganizationRegistrationChallengeId {
    pub const KIND_PREFIX: &'static str = "ak:organization_registration_challenge:";

    pub fn from_bytes(challenge: [u8; 32]) -> Self {
        Self(format!(
            "{}{}",
            Self::KIND_PREFIX,
            URL_SAFE_NO_PAD.encode(challenge)
        ))
    }

    pub fn challenge_bytes(&self) -> [u8; 32] {
        let encoded = self
            .0
            .strip_prefix(Self::KIND_PREFIX)
            .expect("validated challenge id carries its prefix");
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("validated challenge id carries base64url bytes");
        decoded
            .try_into()
            .expect("validated challenge id decodes to 32 bytes")
    }
}

impl OrganizationRegistrationReceiptId {
    pub const KIND_PREFIX: &'static str = "ak:organization_registration_receipt:";

    pub fn from_digest(digest: [u8; 32]) -> Self {
        let mut token = [0_u8; 33];
        token[0] = DigestSuiteCode::Sha256.as_u8();
        token[1..].copy_from_slice(&digest);
        Self(encode_digest_token(Self::KIND_PREFIX, token))
    }

    pub fn from_sha256_bytes(bytes: &[u8]) -> Self {
        Self::from_digest(arkret_canonical::canonical::sha256_bytes(bytes))
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        let token = decode_digest_token(&self.0, Self::KIND_PREFIX)
            .expect("validated receipt id carries a canonical digest token");
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&token[1..]);
        digest
    }
}

impl ServiceRegistrationReceiptId {
    pub const KIND_PREFIX: &'static str = "ak:service_registration_receipt:";

    pub fn from_digest(digest: [u8; 32]) -> Self {
        let mut token = [0_u8; 33];
        token[0] = DigestSuiteCode::Sha256.as_u8();
        token[1..].copy_from_slice(&digest);
        Self(encode_digest_token(Self::KIND_PREFIX, token))
    }

    pub fn from_sha256_bytes(bytes: &[u8]) -> Self {
        Self::from_digest(arkret_canonical::canonical::sha256_bytes(bytes))
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        let token = decode_digest_token(&self.0, Self::KIND_PREFIX)
            .expect("validated receipt id carries a canonical digest token");
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&token[1..]);
        digest
    }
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
