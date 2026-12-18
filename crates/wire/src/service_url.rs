//! Canonical Service base URL used by authenticated service resolution and registration.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use crate::{Result, WireError};

/// Canonical public base URL used as one half of a service registration key.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CanonicalServiceUrl(String);

impl CanonicalServiceUrl {
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let raw = value.as_ref().trim();
        let mut url = Url::parse(raw).map_err(|error| {
            WireError::Protocol(format!("invalid service public base: {error}"))
        })?;
        if !matches!(url.scheme(), "https" | "http") {
            return Err(WireError::Protocol(
                "service public base scheme must be https or explicit-development http".to_owned(),
            ));
        }
        if url.host_str().is_none() {
            return Err(WireError::Protocol(
                "service public base must include a host".to_owned(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(WireError::Protocol(
                "service public base must not contain userinfo".to_owned(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(WireError::Protocol(
                "service public base must not contain a query or fragment".to_owned(),
            ));
        }
        let path = url.path().trim_end_matches('/');
        let canonical_path = if path.is_empty() {
            "/".to_owned()
        } else {
            format!("{path}/")
        };
        url.set_path(&canonical_path);
        let canonical = url.to_string();
        if canonical != raw {
            return Err(WireError::Protocol(format!(
                "service public base is not canonical; use {canonical}"
            )));
        }
        Ok(Self(canonical))
    }

    pub fn canonicalize(value: impl AsRef<str>) -> Result<Self> {
        let raw = value.as_ref().trim();
        let mut url = Url::parse(raw).map_err(|error| {
            WireError::Protocol(format!("invalid service public base: {error}"))
        })?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
            return Err(WireError::Protocol(
                "service public base must be an http(s) URL with a host".to_owned(),
            ));
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(WireError::Protocol(
                "service public base must not contain userinfo, query, or fragment".to_owned(),
            ));
        }
        let path = url.path().trim_end_matches('/');
        let canonical_path = if path.is_empty() {
            "/".to_owned()
        } else {
            format!("{path}/")
        };
        url.set_path(&canonical_path);
        Self::new(url.as_str())
    }

    pub fn require_https(&self) -> Result<()> {
        if self.0.starts_with("https://") {
            Ok(())
        } else {
            Err(WireError::Protocol(format!(
                "production service public base must use https: {}",
                self.0
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_url(&self) -> Url {
        Url::parse(&self.0).expect("CanonicalServiceUrl always stores a parsed URL")
    }
}

impl fmt::Debug for CanonicalServiceUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("CanonicalServiceUrl")
            .field(&self.0)
            .finish()
    }
}

impl fmt::Display for CanonicalServiceUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for CanonicalServiceUrl {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalServiceUrl {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}
