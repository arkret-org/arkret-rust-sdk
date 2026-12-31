//! UTC instants backed by Jiff with Arkret's serialization and database integrations.

use std::fmt;
use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::str::FromStr;

use jiff::tz::TimeZone;
use jiff::{SignedDuration, civil};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An absolute UTC instant. The wrapper centralizes wire serialization and
/// optional database/OpenAPI integration while Jiff owns all time arithmetic.
/// UTC civil representation preserves the complete RFC3339 calendar range,
/// including the final day of year 9999 that Jiff Timestamp excludes to
/// reserve space for timezone offsets.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[cfg_attr(
    feature = "postgres",
    derive(diesel::expression::AsExpression, diesel::deserialize::FromSqlRow)
)]
#[cfg_attr(feature = "postgres", diesel(sql_type = diesel::sql_types::Timestamptz))]
pub struct Timestamp(civil::DateTime);

#[cfg(feature = "conformance-clock")]
static CLOCK_OFFSET: std::sync::OnceLock<SignedDuration> = std::sync::OnceLock::new();

const UNIX_EPOCH: civil::DateTime = civil::date(1970, 1, 1).at(0, 0, 0, 0);

impl Default for Timestamp {
    fn default() -> Self {
        Self::UNIX_EPOCH
    }
}

impl Timestamp {
    pub const MIN: Self = Self(civil::DateTime::MIN);
    pub const MAX: Self = Self(civil::DateTime::MAX);
    pub const UNIX_EPOCH: Self = Self(UNIX_EPOCH);

    /// Install a fixed UTC offset once at startup in an isolated conformance process.
    /// This never changes the monotonic clock or the interpretation of wire timestamps.
    #[cfg(feature = "conformance-clock")]
    pub fn set_conformance_offset(offset: SignedDuration) -> Result<(), SignedDuration> {
        CLOCK_OFFSET.set(offset)
    }

    pub fn now() -> Self {
        let now = jiff::Timestamp::now();
        #[cfg(feature = "conformance-clock")]
        let now = now + CLOCK_OFFSET.get().copied().unwrap_or_default();
        crate::canonical::normalize_timestamp_canonical(Self::from_jiff(now))
    }

    pub fn from_jiff(value: jiff::Timestamp) -> Self {
        Self(TimeZone::UTC.to_datetime(value))
    }

    pub fn to_jiff(self) -> Result<jiff::Timestamp, jiff::Error> {
        TimeZone::UTC.to_timestamp(self.0)
    }

    pub fn utc_datetime(self) -> civil::DateTime {
        self.0
    }

    pub fn from_second(seconds: i64) -> Result<Self, jiff::Error> {
        UNIX_EPOCH
            .checked_add(SignedDuration::from_secs(seconds))
            .map(Self)
    }

    pub fn from_millisecond(millis: i64) -> Result<Self, jiff::Error> {
        UNIX_EPOCH
            .checked_add(SignedDuration::from_millis(millis))
            .map(Self)
    }

    pub fn from_microsecond(micros: i64) -> Result<Self, jiff::Error> {
        UNIX_EPOCH
            .checked_add(SignedDuration::from_micros(micros))
            .map(Self)
    }

    pub fn from_nanosecond(nanos: i128) -> Result<Self, jiff::Error> {
        match SignedDuration::try_from_nanos_i128(nanos) {
            Some(duration) => UNIX_EPOCH.checked_add(duration).map(Self),
            None => jiff::Timestamp::from_nanosecond(nanos).map(Self::from_jiff),
        }
    }

    /// Compose seconds and a nonnegative fractional nanosecond component.
    pub fn from_parts(seconds: i64, nanosecond: u32) -> Option<Self> {
        if nanosecond >= 1_000_000_000 {
            return None;
        }
        Self::from_nanosecond(i128::from(seconds) * 1_000_000_000 + i128::from(nanosecond)).ok()
    }

    /// Construct an instant from UTC calendar components.
    pub fn from_utc_calendar(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> Option<Self> {
        let local = civil::DateTime::new(
            year.try_into().ok()?,
            month.try_into().ok()?,
            day.try_into().ok()?,
            hour.try_into().ok()?,
            minute.try_into().ok()?,
            second.try_into().ok()?,
            0,
        )
        .ok()?;
        Some(Self(local))
    }

    /// Floor to the signed Unix timeline, including instants before the epoch.
    pub fn as_second(self) -> i64 {
        self.0
            .duration_since(UNIX_EPOCH)
            .as_nanos()
            .div_euclid(1_000_000_000) as i64
    }
    pub fn as_millisecond(self) -> i64 {
        self.0
            .duration_since(UNIX_EPOCH)
            .as_nanos()
            .div_euclid(1_000_000) as i64
    }
    pub fn as_microsecond(self) -> i64 {
        self.0
            .duration_since(UNIX_EPOCH)
            .as_nanos()
            .div_euclid(1_000) as i64
    }
    pub fn as_nanosecond(self) -> i128 {
        self.0.duration_since(UNIX_EPOCH).as_nanos()
    }
    pub fn subsec_nanosecond(self) -> u32 {
        self.as_nanosecond().rem_euclid(1_000_000_000) as u32
    }
    pub fn replace_nanosecond(self, nanos: u32) -> Option<Self> {
        Self::from_parts(self.as_second(), nanos)
    }

    pub fn checked_add(self, duration: SignedDuration) -> Option<Self> {
        self.0.checked_add(duration).ok().map(Self)
    }
    pub fn checked_sub(self, duration: SignedDuration) -> Option<Self> {
        self.0.checked_sub(duration).ok().map(Self)
    }
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }
    pub fn to_zoned_datetime(self, timezone: TimeZone) -> Result<jiff::ZonedDateTime, jiff::Error> {
        Ok(self.to_jiff()?.to_zoned_datetime(timezone))
    }

    /// RFC 3339 time for external protocols and persisted data. Preserve the
    /// historical fractional-width convention so signed audit data is stable.
    pub fn format_rfc3339(self, zulu: bool) -> String {
        let nanos = self.subsec_nanosecond();
        let format = if nanos == 0 {
            "%Y-%m-%dT%H:%M:%S"
        } else if nanos.is_multiple_of(1_000_000) {
            "%Y-%m-%dT%H:%M:%S%.3f"
        } else if nanos.is_multiple_of(1_000) {
            "%Y-%m-%dT%H:%M:%S%.6f"
        } else {
            "%Y-%m-%dT%H:%M:%S%.9f"
        };
        let mut text = self.0.strftime(format).to_string();
        text.push_str(if zulu { "Z" } else { "+00:00" });
        text
    }
}

impl FromStr for Timestamp {
    type Err = jiff::Error;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.strip_suffix('Z') {
            Some(utc) => utc.parse::<civil::DateTime>().map(Self),
            None => text.parse::<jiff::Timestamp>().map(Self::from_jiff),
        }
    }
}
impl fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.format_rfc3339(true))
    }
}
impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.subsec_nanosecond().is_multiple_of(1_000_000) || self.utc_datetime().year() < 0 {
            return Err(serde::ser::Error::custom(
                "expected a four-digit UTC year and exact milliseconds",
            ));
        }
        serializer.serialize_str(&crate::canonical::format_timestamp_canonical(*self))
    }
}
impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::canonical::parse_timestamp_canonical(&String::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}
impl Add<SignedDuration> for Timestamp {
    type Output = Self;
    fn add(self, duration: SignedDuration) -> Self {
        Self(self.0 + duration)
    }
}
impl Sub<SignedDuration> for Timestamp {
    type Output = Self;
    fn sub(self, duration: SignedDuration) -> Self {
        Self(self.0 - duration)
    }
}
impl Sub for Timestamp {
    type Output = SignedDuration;
    fn sub(self, earlier: Self) -> SignedDuration {
        self.duration_since(earlier)
    }
}
impl AddAssign<SignedDuration> for Timestamp {
    fn add_assign(&mut self, duration: SignedDuration) {
        *self = *self + duration;
    }
}
impl SubAssign<SignedDuration> for Timestamp {
    fn sub_assign(&mut self, duration: SignedDuration) {
        *self = *self - duration;
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for Timestamp {
    fn to_schema(_: &mut salvo_oapi::Components) -> salvo_oapi::RefOr<salvo_oapi::Schema> {
        salvo_oapi::Object::new()
            .schema_type(salvo_oapi::BasicType::String)
            .format(salvo_oapi::SchemaFormat::KnownFormat(
                salvo_oapi::KnownFormat::DateTime,
            ))
            .into()
    }
}

#[cfg(feature = "postgres")]
impl diesel::serialize::ToSql<diesel::sql_types::Timestamptz, diesel::pg::Pg> for Timestamp {
    fn to_sql<'b>(
        &'b self,
        out: &mut diesel::serialize::Output<'b, '_, diesel::pg::Pg>,
    ) -> diesel::serialize::Result {
        use jiff_diesel::ToDiesel;
        let value = self.0.to_diesel();
        diesel::serialize::ToSql::<diesel::sql_types::Timestamp, diesel::pg::Pg>::to_sql(
            &value,
            &mut out.reborrow(),
        )
    }
}
#[cfg(feature = "postgres")]
impl diesel::deserialize::FromSql<diesel::sql_types::Timestamptz, diesel::pg::Pg> for Timestamp {
    fn from_sql(bytes: diesel::pg::PgValue<'_>) -> diesel::deserialize::Result<Self> {
        let diesel::pg::data_types::PgTimestamp(micros) = diesel::deserialize::FromSql::<
            diesel::sql_types::Timestamptz,
            diesel::pg::Pg,
        >::from_sql(bytes)?;
        Ok(Self(
            civil::date(2000, 1, 1)
                .at(0, 0, 0, 0)
                .checked_add(SignedDuration::from_micros(micros))?,
        ))
    }
}

#[cfg(feature = "json-schema")]
impl schemars::JsonSchema for Timestamp {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Timestamp".into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string", "format":"date-time"})
    }
}

/// Whole Unix seconds for protocols such as JWT NumericDate.
pub mod unix_seconds {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Timestamp;

    pub fn serialize<S: Serializer>(value: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(value.as_second())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
        Timestamp::from_second(i64::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
    pub mod option {
        use super::*;
        pub fn serialize<S: Serializer>(
            value: &Option<Timestamp>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(timestamp) => serializer.serialize_some(&timestamp.as_second()),
                None => serializer.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Timestamp>, D::Error> {
            Option::<i64>::deserialize(deserializer)?
                .map(Timestamp::from_second)
                .transpose()
                .map_err(serde::de::Error::custom)
        }
    }
}

/// Signed elapsed seconds, used where the API declares an integer duration.
pub mod duration_seconds {
    use jiff::SignedDuration;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(
        value: &SignedDuration,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(value.as_secs())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SignedDuration, D::Error> {
        Ok(SignedDuration::from_secs(i64::deserialize(deserializer)?))
    }
    pub mod option {
        use super::*;
        pub fn serialize<S: Serializer>(
            value: &Option<SignedDuration>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match value {
                Some(duration) => serializer.serialize_some(&duration.as_secs()),
                None => serializer.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<SignedDuration>, D::Error> {
            Ok(Option::<i64>::deserialize(deserializer)?.map(SignedDuration::from_secs))
        }
    }
}
