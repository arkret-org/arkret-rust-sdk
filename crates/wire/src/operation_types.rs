//! Operation identifiers and signatures.

use std::fmt;

use arkret_canonical::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::DidUrl;

impl crate::ServiceOperationId {
    /// Stable endpoint projection for OpenAPI and local idempotency keys.
    pub fn endpoint_id(self) -> &'static str {
        self.as_str()
            .strip_suffix(".v1")
            .expect("registered Service operations are versioned")
    }
}

#[test]
fn endpoint_projections_preserve_each_registered_operation() {
    for op in crate::ServiceOperationId::ALL {
        assert_eq!(format!("{}.v1", op.endpoint_id()), op.as_str());
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ProtocolOpaqueId(String);

impl ProtocolOpaqueId {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if value.is_empty() || value.chars().count() > 512 {
            return Err("protocol opaque id must contain 1 to 512 characters");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProtocolOpaqueId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for ProtocolOpaqueId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ProtocolOpaqueId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

macro_rules! semantic_opaque_id {
    ($name:ident, $label:literal) => {
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
        pub struct $name(ProtocolOpaqueId);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
                ProtocolOpaqueId::new(value)
                    .map(Self)
                    .map_err(|_| concat!($label, " must contain 1 to 512 characters"))
            }

            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
            }
        }

        impl From<ProtocolOpaqueId> for $name {
            fn from(value: ProtocolOpaqueId) -> Self {
                Self(value)
            }
        }

        impl From<$name> for ProtocolOpaqueId {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

semantic_opaque_id!(IdempotencyKey, "idempotency key");
semantic_opaque_id!(ReservationHandle, "reservation handle");
/// SHA-256 of the raw MLS KeyPackage. Never an opaque business identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
pub struct KeyPackageRef(String);

impl KeyPackageRef {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        let hex = value
            .strip_prefix("sha256:")
            .ok_or("invalid KeyPackage digest suite")?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("expected a lower-case SHA-256 KeyPackage digest");
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for KeyPackageRef {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for KeyPackageRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[test]
fn keypackage_reference_requires_exact_lowercase_sha256() {
    assert!(KeyPackageRef::new(format!("sha256:{}", "f".repeat(64))).is_ok());
    for value in [
        "opaque".to_owned(),
        format!("sha256:{}", "F".repeat(64)),
        format!("sha256:{}", "0".repeat(63)),
    ] {
        assert!(serde_json::from_value::<KeyPackageRef>(serde_json::json!(value)).is_err());
    }
}
semantic_opaque_id!(KeyPackageClaimId, "key package claim id");
semantic_opaque_id!(EffectId, "effect id");
semantic_opaque_id!(MlsCiphersuiteId, "MLS ciphersuite id");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ProtocolSignature {
    pub verification_method: DidUrl,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: String,
}
