//! Content-addressed signer-evidence locator.

use arkret_identifiers::{DigestSuiteCode, decode_digest_token, encode_digest_token};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{Hash, Result, WireError};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
pub struct SignerEvidenceRef(String);

impl SignerEvidenceRef {
    pub const ID_KIND: &'static str = "signer_evidence";
    pub const KIND_PREFIX: &'static str = "ak:signer_evidence:";

    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !matches!(
            decode_digest_token(&value, Self::KIND_PREFIX),
            Some(bytes) if bytes[0] == DigestSuiteCode::Sha256 as u8
        ) {
            return Err(WireError::Protocol(
                "invalid signer evidence reference".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn from_digest(digest: [u8; 32]) -> Self {
        let mut tagged = [0u8; 33];
        tagged[0] = DigestSuiteCode::Sha256 as u8;
        tagged[1..].copy_from_slice(&digest);
        Self(encode_digest_token(Self::KIND_PREFIX, tagged))
    }

    pub fn from_sha256_bytes(bytes: &[u8]) -> Self {
        Self::from_digest(arkret_canonical::sha256_bytes(bytes))
    }

    pub fn digest_bytes(&self) -> [u8; 32] {
        let bytes =
            decode_digest_token(&self.0, Self::KIND_PREFIX).expect("validated signer evidence ref");
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[1..]);
        digest
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn content_digest(&self) -> Result<Hash> {
        let mut hex = String::with_capacity("sha256:".len() + 64);
        hex.push_str("sha256:");
        for byte in self.digest_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(Hash::new(hex)?)
    }
}

impl TryFrom<String> for SignerEvidenceRef {
    type Error = WireError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl std::str::FromStr for SignerEvidenceRef {
    type Err = WireError;

    fn from_str(value: &str) -> Result<Self> {
        Self::new(value)
    }
}

impl std::fmt::Display for SignerEvidenceRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SignerEvidenceRef {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignerEvidenceRef {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl AsRef<str> for SignerEvidenceRef {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
