//! Opaque cursor transport and pagination bounds.

use serde::{Deserialize, Serialize};

use crate::{CURSOR_MAX_SUFFIX_LEN, Result, WireError};

/// Check the lexical form of an opaque subscribe-frame or continuation cursor.
pub fn validate_stream_cursor(value: &str, field: &str) -> Result<()> {
    let suffix = value
        .strip_prefix("ak:cursor:")
        .ok_or_else(|| WireError::Protocol(format!("{field} is not an ak:cursor: value")))?;
    if !(1..=CURSOR_MAX_SUFFIX_LEN).contains(&suffix.len())
        || !suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(WireError::Protocol(format!(
            "{field} is not a bounded cursor"
        )));
    }
    Ok(())
}

/// Shared HTTP cursor/limit query; the operation supplies its own item bound.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PageQuery {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub limit: Option<u32>,
}

impl PageQuery {
    pub fn validate(&self, maximum: u32) -> Result<()> {
        if let Some(cursor) = &self.cursor {
            validate_stream_cursor(cursor, "cursor")?;
        }
        if self
            .limit
            .is_some_and(|limit| limit == 0 || limit > maximum)
        {
            return Err(WireError::Protocol(
                "page limit exceeds the operation bound".into(),
            ));
        }
        Ok(())
    }
}

/// Check a page without decoding the issuing service's opaque cursor.
pub fn validate_page_boundary(
    count: usize,
    maximum: usize,
    has_more: bool,
    next_cursor: Option<&str>,
) -> Result<()> {
    if count > maximum || has_more != next_cursor.is_some() {
        return Err(WireError::Protocol(
            "page count or continuation boundary is invalid".into(),
        ));
    }
    if let Some(cursor) = next_cursor {
        validate_stream_cursor(cursor, "next_cursor")?;
    }
    Ok(())
}

pub const MAX_SELF_READ_PAGE_BYTES: usize = 8 * 1024 * 1024;

pub fn validate_self_read_page_bytes<T: Serialize>(page: &T) -> Result<()> {
    if arkret_canonical::canonical_json_bytes(page)?.len() > MAX_SELF_READ_PAGE_BYTES {
        return Err(WireError::Protocol(
            "canonical self-read page exceeds 8 MiB".into(),
        ));
    }
    Ok(())
}
