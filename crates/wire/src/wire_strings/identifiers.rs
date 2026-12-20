use super::*;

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
pub struct MimiRoomUri(pub(super) String);

/// Closed upper bound on the canonical wire form, in octets.
pub(super) const MIMI_ROOM_URI_MAX_LEN: usize = 512;

/// The scheme's default port. Writing it explicitly is a second spelling of the
/// same room, so it is rejected rather than stripped.
pub(super) const MIMI_DEFAULT_PORT: u32 = 443;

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
pub(super) fn validate_mimi_authority(authority: &str) -> Result<(), &'static str> {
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
pub(super) fn validate_mimi_path(path: &str) -> Result<(), &'static str> {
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

pub(super) fn validate_mimi_segment(segment: &str) -> Result<(), &'static str> {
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

pub(super) const fn is_uri_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

pub(super) const fn is_upper_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'A'..=b'F')
}

pub(super) const fn hex_value(byte: u8) -> u8 {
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
pub struct MimiUri(pub(super) String);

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
pub struct DidUrl(pub(super) String);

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
pub struct DidKey(pub(super) String);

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

pub(super) fn deserialize_non_typed_with_limit<'de, D, T>(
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
