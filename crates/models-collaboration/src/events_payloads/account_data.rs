//! Account-data event payloads.

use serde::ser::SerializeStruct;

use crate::internal_prelude::*;
use crate::objects::read_receipts::NotificationIdentity;

/// `ak.notifications.inbox.<notification_id>` per the account-data key
/// registry.
pub fn notification_inbox_account_data_key(notification_id: &NotificationIdentity) -> String {
    format!(
        "{}.{}",
        AccountDataKey::NOTIFICATIONS_INBOX,
        notification_id.as_str()
    )
}

/// Inverse of [`notification_inbox_account_data_key`].
pub fn notification_inbox_account_data_key_notification_id(
    account_data_key: &str,
) -> Option<NotificationIdentity> {
    account_data_key
        .strip_prefix(AccountDataKey::NOTIFICATIONS_INBOX)?
        .strip_prefix('.')
        .and_then(|notification_id| NotificationIdentity::new(notification_id.to_owned()).ok())
}

/// Presence-aware account-data body.
///
/// The schema permits any JSON value, including explicit `null`, so a plain
/// `Option<Value>` cannot distinguish a present null from an absent field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AccountDataBody {
    #[default]
    Absent,
    Value(Value),
}

impl AccountDataBody {
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    pub fn as_value(&self) -> Option<&Value> {
        match self {
            Self::Absent => None,
            Self::Value(value) => Some(value),
        }
    }
}

impl From<Value> for AccountDataBody {
    fn from(value: Value) -> Self {
        Self::Value(value)
    }
}

impl Serialize for AccountDataBody {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Absent => serializer.serialize_none(),
            Self::Value(value) => value.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for AccountDataBody {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Value::deserialize(deserializer).map(Self::Value)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountDataSetPayloadWire {
    key: NonEmptyString,
    #[serde(with = "arkret_canonical::serde_helpers::replace_expected_int64_decimal")]
    expected_server_revision: u64,
    #[serde(default)]
    body: AccountDataBody,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    encrypted_payload: Option<arkret_models_crypto::AccountDataEncryptedValue>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    tombstone: Option<bool>,
}

impl Serialize for AccountDataSetPayload {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        let mut fields = serializer.serialize_struct("AccountDataSetPayload", 3)?;
        fields.serialize_field("key", &self.key)?;
        if let Some(body) = self.body.as_value() {
            fields.serialize_field("body", body)?;
        } else if let Some(encrypted) = &self.encrypted_payload {
            fields.serialize_field("encrypted_payload", encrypted)?;
        } else {
            fields.serialize_field("tombstone", &true)?;
        }
        fields.serialize_field(
            "expected_server_revision",
            &self.expected_server_revision.to_string(),
        )?;
        fields.end()
    }
}

impl TryFrom<AccountDataSetPayloadWire> for AccountDataSetPayload {
    type Error = WireError;
    fn try_from(wire: AccountDataSetPayloadWire) -> Result<Self> {
        if wire.tombstone == Some(false) {
            return Err(WireError::Protocol(
                "account_data_set_payload.tombstone must be true when present".into(),
            ));
        }
        let payload = Self {
            key: wire.key,
            expected_server_revision: wire.expected_server_revision,
            body: wire.body,
            encrypted_payload: wire.encrypted_payload,
            tombstone: wire.tombstone.unwrap_or(false),
        };
        payload.validate()?;
        Ok(payload)
    }
}

impl AccountDataSetPayload {
    /// Enforce the schema's `body | encrypted_payload | tombstone=true`
    /// any-of requirement for values constructed directly in Rust.
    pub fn validate(&self) -> Result<()> {
        if self.expected_server_revision >= i64::MAX as u64 {
            return Err(WireError::Protocol(
                "account data revision exhausted".into(),
            ));
        }
        let branches = usize::from(!self.body.is_absent())
            + usize::from(self.encrypted_payload.is_some())
            + usize::from(self.tombstone);
        if branches != 1 {
            return Err(WireError::Protocol(
                "account_data_set_payload requires body, encrypted_payload, or tombstone=true"
                    .to_owned(),
            ));
        }
        let descriptor = arkret_wire::registry_descriptors::account_data_pattern(self.key.as_str())
            .ok_or_else(|| WireError::Protocol("unregistered account data key".into()))?;
        if !self.tombstone
            && !matches!(
                (descriptor.storage, self.encrypted_payload.is_some()),
                ("encrypted_account_data", true) | ("plaintext_account_data", false)
            )
        {
            return Err(WireError::Protocol(
                "account data storage does not match registered key".into(),
            ));
        }
        if let Some(value) = &self.encrypted_payload {
            value.validate()?;
        }
        Ok(())
    }
}

include!("generated/account_data_contracts.rs");
