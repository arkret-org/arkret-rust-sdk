//! Untrusted station locators shared by Realm bootstrap and MLS admission.
use serde::{Deserialize, Serialize};

use crate::{DidCoreId, Result, WireError};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityLocatorSource {
    Invite,
    Directory,
    Cache,
}

/// Registered `maxItems` bound of every `authority_locator_hints` array.
pub const AUTHORITY_LOCATOR_HINTS_MAX: usize = 8;

/// Validates one `authority_locator_hints` array exactly as every carrier that
/// references `realm-join-candidate.schema.json` registers it: one to eight
/// closed locator cores, strictly sorted by `service_id` UTF-8 bytes, with
/// `service_id` as the semantic identity key. A duplicate or a conflicting
/// representation of one `service_id` invalidates the whole array.
pub fn validate_authority_locator_hints(hints: &[RealmJoinCandidate]) -> Result<()> {
    if hints.is_empty() || hints.len() > AUTHORITY_LOCATOR_HINTS_MAX {
        return Err(WireError::Protocol(
            "authority_locator_hints requires 1..=8 locator cores".to_owned(),
        ));
    }
    for (index, hint) in hints.iter().enumerate() {
        hint.validate()?;
        if index > 0 && hints[index - 1].service_id.as_str() >= hint.service_id.as_str() {
            return Err(WireError::Protocol(
                "authority locator hints must be strictly sorted by service_id with no duplicate identity"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Producer-side canonicalization of one `authority_locator_hints` array.
///
/// Orders the cores by `service_id` UTF-8 bytes and then applies the same
/// validation every consumer repeats. Two cores naming one `service_id`, even
/// byte-identical ones, reject the whole set: the producer never picks a
/// winner, merges fields, or silently deduplicates.
pub fn canonicalize_authority_locator_hints(
    mut hints: Vec<RealmJoinCandidate>,
) -> Result<Vec<RealmJoinCandidate>> {
    hints.sort_by(|left, right| {
        left.service_id
            .as_str()
            .as_bytes()
            .cmp(right.service_id.as_str().as_bytes())
    });
    validate_authority_locator_hints(&hints)?;
    Ok(hints)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmJoinCandidateServiceKind {
    Station,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmJoinCandidate {
    pub service_kind: RealmJoinCandidateServiceKind,
    pub service_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub endpoint_url: Option<String>,
    pub source: AuthorityLocatorSource,
}

impl RealmJoinCandidate {
    /// Validates the locator-local constraints of the closed current-v1 core.
    ///
    /// Realm scope and freshness deliberately belong to the enclosing carrier;
    /// callers must not infer either from this untrusted locator.
    pub fn validate(&self) -> Result<()> {
        if self
            .endpoint_url
            .as_ref()
            .is_some_and(|url| !url.starts_with("https://"))
        {
            return Err(WireError::Protocol(
                "Realm join candidate endpoint_url must use https".to_owned(),
            ));
        }
        Ok(())
    }
}
