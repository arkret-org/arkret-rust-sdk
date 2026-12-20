//! Shared serde helpers for protocol wire types.

use serde::Deserialize;
use serde_json::Value;

use crate::{Timestamp, canonical};

/// External DID method timestamps are RFC 3339 strings. They are not
/// Arkret millisecond timestamps. Verify original documents over the raw JSON.
pub mod did_timestamp {
    use super::*;

    pub fn parse(value: &str) -> Result<Timestamp, &'static str> {
        let bytes = value.as_bytes();
        if bytes.len() < 20
            || !matches!(bytes[10], b'T' | b't')
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            return Err("expected an RFC 3339 DID timestamp");
        }
        let end = if matches!(bytes.last(), Some(b'Z' | b'z')) {
            bytes.len() - 1
        } else if matches!(bytes[bytes.len() - 6], b'+' | b'-') && bytes[bytes.len() - 3] == b':' {
            bytes.len() - 6
        } else {
            return Err("expected a DID timestamp offset");
        };
        if end != 19
            && (!(21..=29).contains(&end)
                || bytes[19] != b'.'
                || !bytes[20..end].iter().all(u8::is_ascii_digit))
        {
            return Err("invalid DID timestamp precision");
        }
        value.parse().map_err(|_| "invalid DID timestamp")
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Timestamp, D::Error> {
        parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }

    pub fn serialize<S: serde::Serializer>(
        value: &Timestamp,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.format_rfc3339(true))
    }
}

/// Canonical, unpadded 64-octet detached signature on the wire.
pub mod signature_64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn valid(value: &str) -> bool {
        value.len() == 86 && crate::base64url_decode(value).is_ok_and(|bytes| bytes.len() == 64)
    }

    pub fn serialize<S: Serializer, T: AsRef<str>>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let value = value.as_ref();
        if !valid(value) {
            return Err(serde::ser::Error::custom(
                "expected a canonical 64-octet signature",
            ));
        }
        serializer.serialize_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de> + AsRef<str>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        let value = T::deserialize(deserializer)?;
        if !valid(value.as_ref()) {
            return Err(serde::de::Error::custom(
                "expected a canonical 64-octet signature",
            ));
        }
        Ok(value)
    }
}

/// Full-width logical integers use canonical decimal strings in JSON and
/// native unsigned integers in binary formats such as CBOR.
pub mod uint64_decimal {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&value.to_string())
        } else {
            serializer.serialize_u64(*value)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        if !deserializer.is_human_readable() {
            return u64::deserialize(deserializer);
        }
        let value = String::deserialize(deserializer)?;
        if value.is_empty()
            || !value.bytes().all(|byte| byte.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0'))
        {
            return Err(serde::de::Error::custom(
                "expected a canonical uint64 decimal string",
            ));
        }
        value.parse().map_err(serde::de::Error::custom)
    }
}

pub mod nonnegative_int64_decimal {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value > i64::MAX as u64 {
            return Err(serde::ser::Error::custom(
                "nonnegative int64 decimal overflow",
            ));
        }
        super::uint64_decimal::serialize(value, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = super::uint64_decimal::deserialize(deserializer)?;
        if value > i64::MAX as u64 {
            return Err(serde::de::Error::custom(
                "nonnegative int64 decimal overflow",
            ));
        }
        Ok(value)
    }
}

pub mod positive_int64_decimal {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value == 0 || *value > i64::MAX as u64 {
            return Err(serde::ser::Error::custom(
                "positive int64 decimal out of range 1..=i64::MAX",
            ));
        }
        super::uint64_decimal::serialize(value, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = super::uint64_decimal::deserialize(deserializer)?;
        if value == 0 || value > i64::MAX as u64 {
            return Err(serde::de::Error::custom(
                "positive int64 decimal out of range 1..=i64::MAX",
            ));
        }
        Ok(value)
    }
}

pub mod replace_expected_int64_decimal {
    use serde::{Deserializer, Serializer};

    pub const MAX_REPLACE_EXPECTED: u64 = (i64::MAX - 1) as u64;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value > MAX_REPLACE_EXPECTED {
            return Err(serde::ser::Error::custom(
                "expected_server_revision exceeds i64::MAX - 1",
            ));
        }
        super::uint64_decimal::serialize(value, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = super::uint64_decimal::deserialize(deserializer)?;
        if value > MAX_REPLACE_EXPECTED {
            return Err(serde::de::Error::custom(
                "expected_server_revision exceeds i64::MAX - 1",
            ));
        }
        Ok(value)
    }
}

pub mod json_safe_u64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub const MAX_JSON_SAFE_UINT: u64 = 9_007_199_254_740_991;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value > MAX_JSON_SAFE_UINT {
            return Err(serde::ser::Error::custom(
                "integer exceeds JSON safe integer upper bound 9007199254740991",
            ));
        }
        serializer.serialize_u64(*value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = u64::deserialize(deserializer)?;
        if value > MAX_JSON_SAFE_UINT {
            return Err(serde::de::Error::custom(
                "integer exceeds JSON safe integer upper bound 9007199254740991",
            ));
        }
        Ok(value)
    }
}

pub mod optional_uint64_decimal {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct Decimal(u64);
    impl Serialize for Decimal {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::uint64_decimal::serialize(&self.0, serializer)
        }
    }
    impl<'de> Deserialize<'de> for Decimal {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::uint64_decimal::deserialize(deserializer).map(Self)
        }
    }
    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        value.map(Decimal).serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Decimal::deserialize(deserializer).map(|value| Some(value.0))
    }
}

pub mod optional_nonnegative_int64_decimal {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct Decimal(u64);
    impl Serialize for Decimal {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::nonnegative_int64_decimal::serialize(&self.0, serializer)
        }
    }
    impl<'de> Deserialize<'de> for Decimal {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::nonnegative_int64_decimal::deserialize(deserializer).map(Self)
        }
    }
    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        value.map(Decimal).serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Decimal::deserialize(deserializer).map(|value| Some(value.0))
    }
}

/// Read a full-width integer at a dynamic JSON boundary without accepting a
/// rounded number or a second spelling of the wire terminal.
pub fn parse_uint64_decimal_value(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    if text.is_empty()
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// Decode an explicitly present nullable member. Without a serde default,
/// this adapter rejects absence and retains a schema-permitted null.
pub fn deserialize_required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Deserialize a present non-null member; `serde(default)` handles absence.
pub fn deserialize_non_null_optional<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)?
        .ok_or_else(|| serde::de::Error::custom("present optional member must not be null"))
        .map(Some)
}

/// Canonical timestamp counterpart of a present non-null optional member.
pub fn deserialize_non_null_optional_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<Timestamp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_canonical_timestamp(deserializer).map(Some)
}

/// Retain one present schema-nullable value, including `Value::Null` or an
/// inner `Option::None`. `serde(default)` represents an absent outer member.
pub fn deserialize_optional_value_preserving_null<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

pub fn serialize_canonical_timestamp<S>(value: &Timestamp, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    // Explicit wire projections also accept internal database instants.
    serde::Serialize::serialize(
        &canonical::normalize_timestamp_canonical(*value),
        serializer,
    )
}

pub fn deserialize_canonical_timestamp<'de, D>(deserializer: D) -> Result<Timestamp, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    canonical::parse_timestamp_canonical(&value).map_err(serde::de::Error::custom)
}

pub fn serialize_optional_canonical_timestamp<S>(
    value: &Option<Timestamp>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(value) => serialize_canonical_timestamp(value, serializer),
        None => serializer.serialize_none(),
    }
}

pub fn deserialize_optional_canonical_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<Timestamp>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(value) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    canonical::parse_timestamp_canonical(&value)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

/// `#[serde(with = ...)]` adapter for a required Arkret timestamp.
pub mod canonical_timestamp {
    pub use super::{
        deserialize_canonical_timestamp as deserialize, serialize_canonical_timestamp as serialize,
    };
}

/// `#[serde(with = ...)]` adapter for an optional Arkret timestamp.
pub mod optional_canonical_timestamp {
    pub use super::{
        deserialize_optional_canonical_timestamp as deserialize,
        serialize_optional_canonical_timestamp as serialize,
    };
}

/// An absent timestamp is optional; an explicitly present null is invalid.
pub mod non_null_optional_canonical_timestamp {
    pub use super::serialize_optional_canonical_timestamp as serialize;

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<crate::Timestamp>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        super::deserialize_canonical_timestamp(deserializer).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detached_signature_serde_enforces_canonical_base64url_tail() {
        #[derive(Debug, Deserialize, serde::Serialize)]
        struct Signature(#[serde(with = "signature_64")] String);

        let prefix = "A".repeat(85);
        for tail in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".chars() {
            let value = format!("{prefix}{tail}");
            let wire = serde_json::to_string(&value).unwrap();
            let accepted = matches!(tail, 'A' | 'Q' | 'g' | 'w');
            assert_eq!(serde_json::from_str::<Signature>(&wire).is_ok(), accepted);
            assert_eq!(serde_json::to_string(&Signature(value)).is_ok(), accepted);
        }

        for suffix in ["A=", "A==", "A\n", ""] {
            let value = format!("{prefix}{suffix}");
            let wire = serde_json::to_string(&value).unwrap();
            assert!(serde_json::from_str::<Signature>(&wire).is_err());
            assert!(serde_json::to_string(&Signature(value)).is_err());
        }
    }

    #[derive(Debug, Deserialize, serde::Serialize)]
    struct RequiredTimestamp {
        #[serde(
            serialize_with = "serialize_canonical_timestamp",
            deserialize_with = "deserialize_canonical_timestamp"
        )]
        at: Timestamp,
    }

    #[test]
    fn present_non_null_optional_rejects_json_null_even_for_raw_value() {
        #[derive(Deserialize)]
        struct OptionalObject {
            #[serde(default, deserialize_with = "deserialize_non_null_optional")]
            value: Option<Value>,
        }
        assert!(
            serde_json::from_str::<OptionalObject>(r#"{}"#)
                .unwrap()
                .value
                .is_none()
        );
        let supplied = serde_json::json!({"value": {"bound": true}});
        assert_eq!(
            serde_json::from_value::<OptionalObject>(supplied.clone())
                .unwrap()
                .value,
            Some(supplied["value"].clone())
        );
        assert!(serde_json::from_str::<OptionalObject>(r#"{"value":null}"#).is_err());
    }

    #[test]
    fn present_nullable_keeps_absent_null_and_borrowed_value_distinct() {
        #[derive(Debug, PartialEq, Deserialize, serde::Serialize)]
        struct OptionalNullable<'a> {
            #[serde(
                default,
                borrow,
                skip_serializing_if = "Option::is_none",
                deserialize_with = "deserialize_optional_value_preserving_null"
            )]
            value: Option<Option<&'a str>>,
        }
        for (wire, expected) in [
            (r#"{}"#, None),
            (r#"{"value":null}"#, Some(None)),
            (r#"{"value":"original"}"#, Some(Some("original"))),
        ] {
            let actual: OptionalNullable<'_> = serde_json::from_str(wire).unwrap();
            assert_eq!(actual.value, expected);
            assert_eq!(serde_json::to_string(&actual).unwrap(), wire);
        }
        assert!(serde_json::from_str::<OptionalNullable<'_>>(r#"{"value":42}"#).is_err());

        #[derive(Deserialize, serde::Serialize)]
        struct OptionalJson {
            #[serde(
                default,
                skip_serializing_if = "Option::is_none",
                deserialize_with = "deserialize_optional_value_preserving_null"
            )]
            value: Option<Value>,
        }
        for wire in [r#"{}"#, r#"{"value":null}"#, r#"{"value":{"child":null}}"#] {
            let actual: OptionalJson = serde_json::from_str(wire).unwrap();
            assert_eq!(serde_json::to_string(&actual).unwrap(), wire);
        }
    }

    #[test]
    fn required_nullable_and_required_non_null_values_are_distinct() {
        #[derive(Deserialize, serde::Serialize)]
        struct RequiredMembers {
            required: String,
            #[serde(deserialize_with = "deserialize_required_nullable")]
            nullable: Option<String>,
        }
        for wire in [
            r#"{"required":"a","nullable":null}"#,
            r#"{"required":"a","nullable":"b"}"#,
        ] {
            let actual: RequiredMembers = serde_json::from_str(wire).unwrap();
            assert_eq!(serde_json::to_string(&actual).unwrap(), wire);
        }
        for wire in [
            r#"{"required":"a"}"#,
            r#"{"required":null,"nullable":null}"#,
            r#"{"nullable":"b"}"#,
        ] {
            assert!(
                serde_json::from_str::<RequiredMembers>(wire).is_err(),
                "{wire}"
            );
        }
    }

    #[test]
    fn wire_deserializer_rejects_before_normalization() {
        for input in [
            r#"{"at":"2026-07-21T10:00:00Z"}"#,
            r#"{"at":"2026-07-21T10:00:00.000+00:00"}"#,
            r#"{"at":"2026-07-21T10:00:00.000000Z"}"#,
            r#"{"at":1784628000734}"#,
        ] {
            assert!(serde_json::from_str::<RequiredTimestamp>(input).is_err());
        }
    }

    #[test]
    fn wire_serializer_floors_and_emits_fixed_milliseconds() {
        let at = "1969-12-31T23:59:59.999500Z".parse::<Timestamp>().unwrap();
        let encoded = serde_json::to_string(&RequiredTimestamp { at }).unwrap();
        assert_eq!(encoded, r#"{"at":"1969-12-31T23:59:59.999Z"}"#);
    }
}

/// Strict positive subset of the shared unsigned 64-bit decimal representation.
pub mod positive_uint64_decimal {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        if *value == 0 {
            return Err(serde::ser::Error::custom(
                "expected positive uint64 decimal",
            ));
        }
        super::uint64_decimal::serialize(value, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = super::uint64_decimal::deserialize(deserializer)?;
        if value == 0 {
            return Err(serde::de::Error::custom("expected positive uint64 decimal"));
        }
        Ok(value)
    }
}
