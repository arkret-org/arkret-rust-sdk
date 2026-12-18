//! Exact embedded IANA timezone rules shared by calendar and authorization.

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Timelike, Utc};
use jiff::tz::TimeZone;
use jiff::{Timestamp, civil};

/// Bundled TZDB release, independent of the operating system.
pub const TZDB_VERSION: &str = match jiff_tzdb::VERSION {
    Some(version) => version,
    None => panic!("embedded TZDB must identify its release"),
};

pub struct IanaTimeZone(TimeZone);

impl IanaTimeZone {
    pub fn parse(name: &str) -> Option<Self> {
        let (canonical_name, data) = jiff_tzdb::get(name)?;
        if canonical_name != name {
            return None;
        }
        TimeZone::tzif(canonical_name, data).ok().map(Self)
    }

    pub fn local_datetime(&self, instant: DateTime<Utc>) -> Option<NaiveDateTime> {
        let nanos = i128::from(instant.timestamp()) * 1_000_000_000
            + i128::from(instant.timestamp_subsec_nanos());
        let local = self.0.to_datetime(Timestamp::from_nanosecond(nanos).ok()?);
        NaiveDate::from_ymd_opt(
            local.year().into(),
            local.month().try_into().ok()?,
            local.day().try_into().ok()?,
        )?
        .and_hms_nano_opt(
            local.hour().try_into().ok()?,
            local.minute().try_into().ok()?,
            local.second().try_into().ok()?,
            local.subsec_nanosecond().try_into().ok()?,
        )
    }

    pub fn resolve_unambiguous(&self, local: NaiveDateTime) -> Option<DateTime<Utc>> {
        let civil = to_civil(local)?;
        to_utc(self.0.to_ambiguous_timestamp(civil).unambiguous().ok()?)
    }

    /// RFC 8984 uses the pre-transition offset for both folds and gaps.
    pub fn resolve_compatible(&self, local: NaiveDateTime) -> Option<DateTime<Utc>> {
        let civil = to_civil(local)?;
        to_utc(self.0.to_ambiguous_timestamp(civil).compatible().ok()?)
    }
}

fn to_civil(local: NaiveDateTime) -> Option<civil::DateTime> {
    civil::DateTime::new(
        local.year().try_into().ok()?,
        local.month().try_into().ok()?,
        local.day().try_into().ok()?,
        local.hour().try_into().ok()?,
        local.minute().try_into().ok()?,
        local.second().try_into().ok()?,
        local.nanosecond().try_into().ok()?,
    )
    .ok()
}

fn to_utc(timestamp: Timestamp) -> Option<DateTime<Utc>> {
    let nanos = timestamp.as_nanosecond();
    DateTime::from_timestamp(
        nanos.div_euclid(1_000_000_000).try_into().ok()?,
        nanos.rem_euclid(1_000_000_000).try_into().ok()?,
    )
}
