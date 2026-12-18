//! Exact embedded IANA timezone rules shared by calendar and authorization.

use jiff::civil::DateTime;
use jiff::tz::TimeZone;

use crate::Timestamp;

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

    pub fn local_datetime(&self, instant: Timestamp) -> Option<DateTime> {
        Some(self.0.to_datetime(instant.to_jiff().ok()?))
    }

    pub fn resolve_unambiguous(&self, local: DateTime) -> Option<Timestamp> {
        self.0
            .to_ambiguous_timestamp(local)
            .unambiguous()
            .ok()
            .map(Timestamp::from_jiff)
    }

    /// RFC 8984 uses the pre-transition offset for both folds and gaps.
    pub fn resolve_compatible(&self, local: DateTime) -> Option<Timestamp> {
        self.0
            .to_ambiguous_timestamp(local)
            .compatible()
            .ok()
            .map(Timestamp::from_jiff)
    }
}
