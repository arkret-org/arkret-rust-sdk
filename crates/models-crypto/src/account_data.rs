//! Closed holder-encrypted account-data envelope.
use arkret_wire::{AEAD_PROFILE_XCHACHA20_POLY1305_V1, Result, SchemaId, Sha256Digest, WireError};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDataEncryptedValue {
    pub schema: String,
    pub version: String,
    pub aead_profile: String,
    pub key_ref: Sha256Digest,
    pub nonce: String,
    pub ciphertext: String,
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "AccountDataEncryptedValue", deny_unknown_fields)]
struct AccountDataEnvelope {
    schema: String,
    version: String,
    aead_profile: String,
    key_ref: Sha256Digest,
    nonce: String,
    ciphertext: String,
}

impl Serialize for AccountDataEncryptedValue {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        AccountDataEnvelope::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AccountDataEncryptedValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = AccountDataEnvelope::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl AccountDataEncryptedValue {
    pub const SCHEMA: &'static str = SchemaId::ACCOUNT_DATA_ENCRYPTED_VALUE_V1;
    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA
            || self.version != "1.0"
            || self.aead_profile != AEAD_PROFILE_XCHACHA20_POLY1305_V1
        {
            return Err(WireError::Protocol(
                "invalid account data envelope profile".into(),
            ));
        }
        let nonce = arkret_canonical::base64url_decode(&self.nonce)?;
        let ciphertext = arkret_canonical::base64url_decode(&self.ciphertext)?;
        if nonce.len() != 24
            || ciphertext.len() < 16
            || arkret_canonical::base64url_encode(&nonce) != self.nonce
            || arkret_canonical::base64url_encode(&ciphertext) != self.ciphertext
        {
            return Err(WireError::Protocol(
                "invalid account data nonce or ciphertext".into(),
            ));
        }
        Ok(())
    }
}
