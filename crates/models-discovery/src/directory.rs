//! Public Realm Directory wire models.
//!
//! Directory results are discovery hints only. They never carry membership,
//! join, history, Event/StreamCommit, source-reference, or authority evidence.

use arkret_wire::{Result, WireError};

pub use crate::generated::directory::{
    DirectoryRealmSearchResponseBody, DirectoryResolveRealmRequestBody,
    DirectorySearchRealmsRequestBody, PublicRealmDirectoryEntry, PublicRealmMetadata,
};

fn invalid(message: impl Into<String>) -> WireError {
    WireError::Protocol(message.into())
}

fn valid_locator(value: &str) -> bool {
    // Check the original spelling before the URL parser can normalize it.
    if value.len() > 2048
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.contains(['#', '\\', '<', '>', '"', '{', '}', '|', '^', '`'])
    {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return false;
    }
    for (i, _) in value.match_indices('%') {
        if !value
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
        {
            return false;
        }
    }
    url::Url::parse(value).is_ok_and(|url| url.has_host() && url.port() != Some(0))
}

impl PublicRealmMetadata {
    pub fn validate(&self) -> Result<()> {
        if self.display_name.is_empty() || self.display_name.chars().count() > 128 {
            return Err(invalid(
                "public Realm display_name must contain 1..=128 characters",
            ));
        }
        if self
            .summary
            .as_ref()
            .is_some_and(|value| value.chars().count() > 512)
        {
            return Err(invalid("public Realm summary exceeds 512 characters"));
        }
        if self
            .public_locator
            .as_ref()
            .is_some_and(|value| !valid_locator(value))
        {
            return Err(invalid("invalid public Realm HTTPS locator"));
        }
        Ok(())
    }
}

impl PublicRealmDirectoryEntry {
    pub fn validate(&self) -> Result<()> {
        self.public_metadata.validate()?;
        if self.expires_at <= self.indexed_at {
            return Err(invalid(
                "public Realm directory entry must expire after indexing",
            ));
        }
        Ok(())
    }
}

impl DirectorySearchRealmsRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.validated_query().map(drop)
    }

    /// Validate the full selector and return the NFC, whitespace-trimmed search literal.
    pub fn validated_query(&self) -> Result<String> {
        if self.query.chars().take(129).count() > 128
            || self.limit.is_some_and(|value| value == 0 || value > 100)
            || self
                .cursor
                .as_ref()
                .is_some_and(|value| value.is_empty() || value.len() > 2048)
        {
            return Err(invalid("invalid public Realm directory search selector"));
        }
        let query = arkret_canonical::to_nfc(self.query.trim());
        if query.is_empty() {
            return Err(invalid("public Realm directory query cannot be blank"));
        }
        Ok(query)
    }
}

impl DirectoryRealmSearchResponseBody {
    pub fn validate(&self) -> Result<()> {
        if self.realms.len() > 100
            || self
                .next_cursor
                .as_ref()
                .is_some_and(|value| value.is_empty() || value.len() > 2048)
        {
            return Err(invalid("invalid public Realm directory search page"));
        }
        self.realms
            .iter()
            .try_for_each(PublicRealmDirectoryEntry::validate)
    }
}

#[cfg(test)]
mod search_tests {
    use super::*;

    #[test]
    fn search_requires_a_literal_after_normalization() {
        let mut selector = DirectorySearchRealmsRequestBody {
            query: String::new(),
            cursor: None,
            limit: Some(1),
        };
        for query in ["", "  ", "\t\u{3000}\u{a0}", &"x".repeat(129)] {
            selector.query = query.into();
            assert!(selector.validate().is_err());
        }
        for (input, expected) in [
            (" \u{754c} ", "\u{754c}"),
            ("\u{a0}e\u{301}\t", "\u{e9}"),
            ("%_!", "%_!"),
        ] {
            selector.query = input.into();
            assert_eq!(selector.validated_query().unwrap(), expected);
        }
        selector.query = "x".repeat(128);
        assert!(selector.validate().is_ok());
        selector.limit = Some(0);
        assert!(selector.validated_query().is_err());
    }
}

#[cfg(test)]
mod tests;
