use super::*;

pub fn realm_key(namespace_key: &[u8], realm_id: &str) -> Result<String> {
    if !realm_id.starts_with("ak:realm:") {
        return Err(WireError::Protocol(
            "realm_key input must be ak:realm typed id".to_owned(),
        ));
    }
    derive_account_data_key(namespace_key, realm_id)
}

pub fn validate_private_account_data_key(key: &str) -> Result<()> {
    if let Some(realm_id) = strip_dotted_namespace(key, AccountDataKey::CONTACTS_REALM) {
        return RealmId::new(realm_id.to_owned()).map(|_| ()).map_err(|_| {
            WireError::Protocol("realm remark key must be ak.contacts.realm.<realm_id>".to_owned())
        });
    }
    if strip_dotted_namespace(key, AccountDataKey::CONTACTS_ACTOR).is_some() {
        return parse_contact_remark_account_data_key(key).map(|_| ());
    }
    if strip_dotted_namespace(key, AccountDataKey::NOTIFICATIONS_INBOX).is_some() {
        return if notification_inbox_account_data_key_notification_id(key).is_some() {
            Ok(())
        } else {
            Err(WireError::Protocol(
                "notification inbox key must be ak.notifications.inbox.<notification_id>"
                    .to_owned(),
            ))
        };
    }
    if let Some(id) = key.strip_prefix("ak.reminder.") {
        return if !id.is_empty() && !contains_raw_object_ref(id) {
            Ok(())
        } else {
            private_key_error()
        };
    }
    if let Some(scheduled_send_id) = key.strip_prefix("ak.scheduled_send.") {
        return ScheduledSendId::new(scheduled_send_id.to_owned())
            .map(|_| ())
            .map_err(|_| {
                WireError::Protocol("scheduled-send key must end with scheduled_send_id".to_owned())
            });
    }
    if let Some(target_key) = key.strip_prefix("ak.snooze.") {
        return if looks_derived_key(target_key) {
            Ok(())
        } else {
            private_key_error()
        };
    }
    if let Some(rest) = key.strip_prefix("ak.saved_item.") {
        let parts = rest.split('.').collect::<Vec<_>>();
        return if matches!(parts.as_slice(), [collection_key, target_key] if looks_derived_key(collection_key) && looks_derived_key(target_key))
        {
            Ok(())
        } else {
            private_key_error()
        };
    }
    if let Some(rest) = key.strip_prefix("ak.draft.") {
        let parts = rest.split('.').collect::<Vec<_>>();
        return if matches!(parts.as_slice(), ["message" | "strand_field", target_key, slot_key] if looks_derived_key(target_key) && !slot_key.is_empty() && !contains_raw_object_ref(slot_key))
        {
            Ok(())
        } else {
            private_key_error()
        };
    }
    if let Some(scope_key) = key.strip_prefix("ak.search.index_manifest.") {
        return if looks_derived_key(scope_key) {
            Ok(())
        } else {
            private_key_error()
        };
    }
    if let Some(transfer_key) = key.strip_prefix("ak.file_transfer.") {
        return if looks_derived_key(transfer_key) && !contains_raw_object_ref(transfer_key) {
            Ok(())
        } else {
            private_key_error()
        };
    }
    private_key_error()
}

/// Tail of a registered account-data namespace whose key pattern separates the
/// namespace from its parameter with `.`. The registry namespaces themselves
/// never carry a trailing separator, so it is spelled once here instead of at
/// every call site.
pub(super) fn strip_dotted_namespace<'a>(key: &'a str, namespace: &str) -> Option<&'a str> {
    key.strip_prefix(namespace)?.strip_prefix('.')
}

pub(super) fn private_key_error() -> Result<()> {
    Err(WireError::Protocol(
        "account-data key must use the registered private key pattern and must not leak raw typed refs"
            .to_owned(),
    ))
}

pub(super) fn contains_raw_object_ref(value: &str) -> bool {
    [
        "ak:strand:",
        "ak:message:",
        "ak:realm:",
        "ak:space:",
        "ak:relation:",
        "ak:event:",
    ]
    .iter()
    .any(|needle| value.contains(needle))
}

pub(super) fn normalize_collection_title(collection_title: &str) -> Result<String> {
    let normalized = collection_title.trim().nfc().collect::<String>();
    if normalized.is_empty() {
        return Err(WireError::Protocol(
            "collection_title must not be empty".to_owned(),
        ));
    }
    Ok(normalized)
}

pub(super) fn validate_object_ref_string(field: &str, value: &str) -> Result<()> {
    let valid = [
        "ak:realm:",
        "ak:space:",
        "ak:strand:",
        "ak:message:",
        "ak:relation:",
        "ak:event:",
    ]
    .iter()
    .any(|prefix| value.starts_with(prefix));
    if valid {
        Ok(())
    } else {
        Err(WireError::Protocol(format!(
            "{field} must be a canonical object_ref typed id"
        )))
    }
}

pub(super) fn validate_key_segment(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.contains(':') || value.contains('/') || value.contains('\\') {
        Err(WireError::Protocol(format!(
            "{field} must be an opaque key segment"
        )))
    } else {
        Ok(())
    }
}

pub fn validate_file_transfer_id(value: &str) -> Result<()> {
    let valid = (22..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'=' | b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(WireError::Protocol(
            "transfer_id must be 22-128 chars from the ak.file_transfer.v1 alphabet".to_owned(),
        ))
    }
}

pub(super) fn validate_blob_ref(value: &str) -> Result<()> {
    let valid_digest = ["ak:blob:sha256:", "ak:blob:blake3:"].iter().any(|prefix| {
        value.strip_prefix(prefix).is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
    });
    if valid_digest {
        Ok(())
    } else {
        Err(WireError::Protocol(
            "file-transfer blob_ref must be content-addressed ak:blob:<suite>:<digest>".to_owned(),
        ))
    }
}

pub(super) fn validate_media_type(value: &str) -> Result<()> {
    let Some((top, sub)) = value.split_once('/') else {
        return Err(WireError::Protocol(
            "file-transfer media_type must be type/constraint_subkind".to_owned(),
        ));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'+' | b'-')
            })
    };
    if valid_part(top) && valid_part(sub) {
        Ok(())
    } else {
        Err(WireError::Protocol(
            "file-transfer media_type must match the v1 media type grammar".to_owned(),
        ))
    }
}

pub(super) fn validate_base64url(field: &str, value: &str) -> Result<()> {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(WireError::Protocol(format!("{field} must be base64url")))
    }
}

pub(super) fn looks_derived_key(value: &str) -> bool {
    value.len() >= 16
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn parse_calendar_timezone(value: &str) -> Result<IanaTimeZone> {
    IanaTimeZone::parse(value).ok_or_else(|| {
        WireError::Protocol("calendar timezone must be an IANA timezone name".to_owned())
    })
}

pub(crate) fn parse_calendar_date(value: &str, field: &str) -> Result<Date> {
    let date = Date::strptime("%Y-%m-%d", value)
        .map_err(|_| WireError::Protocol(format!("{field} must be YYYY-MM-DD")))?;
    if value.len() != 10 || date.strftime("%Y-%m-%d").to_string() != value {
        return Err(WireError::Protocol(format!("{field} is not canonical")));
    }
    Ok(date)
}

/// Strict RFC 8984 `LocalDateTime` narrowed to whole seconds.
///
/// Offsets, a trailing `Z`, bracketed zones and fractional seconds are all
/// rejected: the schedule never carries an absolute instant, and accepting a
/// second spelling would let two producers sign different bytes for the same
/// wall-clock time.
pub(crate) fn parse_calendar_local_date_time(value: &str, field: &str) -> Result<CivilDateTime> {
    if value.len() != 19 || value.as_bytes()[10] != b'T' {
        return Err(WireError::Protocol(format!(
            "{field} must be a whole-second local date-time YYYY-MM-DDTHH:mm:ss"
        )));
    }
    let parsed = CivilDateTime::strptime("%Y-%m-%dT%H:%M:%S", value).map_err(|_| {
        WireError::Protocol(format!(
            "{field} must be a whole-second local date-time YYYY-MM-DDTHH:mm:ss"
        ))
    })?;
    if parsed.strftime("%Y-%m-%dT%H:%M:%S").to_string() != value {
        return Err(WireError::Protocol(format!("{field} is not canonical")));
    }
    Ok(parsed)
}

pub(super) fn validate_tzdb_version(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    let well_formed = bytes.len() == 5
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[4].is_ascii_lowercase();
    if !well_formed {
        return Err(WireError::Protocol(
            "calendar tzdb_version must be an IANA release tag such as 2026a".to_owned(),
        ));
    }
    Ok(())
}

/// Splits a canonical timed occurrence key `YYYY-MM-DDTHH:mm:ss[Zone]`.
pub(super) fn split_bracketed_occurrence(value: &str) -> Result<(CivilDateTime, String)> {
    let Some(zone_start) = value.find('[') else {
        return Err(WireError::Protocol(
            "timed calendar occurrence must be YYYY-MM-DDTHH:mm:ss[Zone]".to_owned(),
        ));
    };
    if !value.ends_with(']') || zone_start == 0 {
        return Err(WireError::Protocol(
            "timed calendar occurrence must end with [Zone]".to_owned(),
        ));
    }
    let zone = &value[zone_start + 1..value.len() - 1];
    parse_calendar_timezone(zone)?;
    let local = parse_calendar_local_date_time(&value[..zone_start], "calendar occurrence")?;
    Ok((local, zone.to_owned()))
}

/// Resolves a local wall-clock time to an instant using the RFC 8984
/// discontinuity rule: both the gap and the fold take the offset in effect
/// *before* the transition, so a fixed local meeting time never drifts and an
/// ambiguous time yields exactly one occurrence.
pub(crate) fn resolve_local_to_instant(
    local: CivilDateTime,
    timezone: &IanaTimeZone,
) -> Result<Timestamp> {
    timezone.resolve_compatible(local).ok_or_else(|| {
        WireError::Protocol(
            "calendar local time could not be resolved in the event timezone".to_owned(),
        )
    })
}

pub(super) fn require_unique<T: Ord>(field: &str, values: &[T]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for value in values {
        if !seen.insert(value) {
            return Err(WireError::Protocol(format!(
                "{field} must not contain duplicates"
            )));
        }
    }
    Ok(())
}

/// HMAC-SHA256 (RFC 2104) via the audited RustCrypto `hmac` crate. Used for
/// blind search index token / shard key derivation; the output bytes are
/// covered by fixture tests and MUST stay stable.
pub(super) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};

    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}
