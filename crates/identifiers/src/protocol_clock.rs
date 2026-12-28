//! Clock comparisons over generated v1 descriptors. No local clock reads.

use std::time::Duration;

use arkret_canonical::Timestamp;

use crate::{
    ClockTier, ProtocolTimeToleranceScenario as Scenario, ProtocolTimeToleranceScenarioDescriptor,
    protocol_time_tolerance_scenario_descriptor,
};

impl Scenario {
    pub const fn rule(self) -> &'static ProtocolTimeToleranceScenarioDescriptor {
        protocol_time_tolerance_scenario_descriptor(self)
    }

    pub const fn clock_tier(self) -> ClockTier {
        self.rule().clock_tier
    }

    /// Clock check at an explicit cut. Epoch seconds are rounded before subtraction.
    pub fn accepts_at(self, subject: Timestamp, cut: Timestamp) -> bool {
        let delta = if self.rule().precision_ms == 1000 {
            (subject.as_second() - cut.as_second()).checked_mul(1000)
        } else {
            subject.as_millisecond().checked_sub(cut.as_millisecond())
        };
        delta.is_some_and(|d| self.rule().accepts_signed_offset_ms(d))
    }

    pub fn accepts_lifetime(self, issued: Timestamp, expires: Timestamp) -> bool {
        expires
            .as_millisecond()
            .checked_sub(issued.as_millisecond())
            .is_some_and(|life| {
                life > 0
                    && self
                        .rule()
                        .max_lifetime_ms
                        .is_none_or(|limit| life <= limit)
            })
    }

    /// Validate a deadline independently of issuance, including issuer-domain budget cuts.
    pub fn before_expiry(self, cut: Timestamp, expires: Timestamp) -> bool {
        match self.rule().expiry {
            "strict" => cut < expires,
            _ => false,
        }
    }

    /// Signed time and absolute deadline only. Bound requests also need remaining_ms.
    pub fn accepts_window(self, issued: Timestamp, expires: Timestamp, cut: Timestamp) -> bool {
        self.accepts_at(issued, cut)
            && self.accepts_lifetime(issued, expires)
            && match self.rule().expiry {
                // A supplied server deadline remains strict even for an issuance-only rule.
                "none" => cut < expires,
                _ => self.before_expiry(cut, expires),
            }
    }

    /// Remaining whole milliseconds after transport. Round the remaining time down for storage.
    /// A non-positive cache duration must not be reused.
    pub fn remaining_ms(
        self,
        issued: Timestamp,
        expires: Timestamp,
        cut: Timestamp,
        elapsed: Duration,
    ) -> Option<i64> {
        let left = self.remaining(issued, expires, cut, elapsed)?;
        let ms = i64::try_from(left.as_millis()).ok()?;
        (ms > 0).then_some(ms)
    }

    /// Sub-millisecond precision for one-shot calls. No elapsed-time check is possible
    /// on a forwarded proof without a locally observed request start.
    pub fn remaining(
        self,
        issued: Timestamp,
        expires: Timestamp,
        cut: Timestamp,
        elapsed: Duration,
    ) -> Option<Duration> {
        let r = self.rule();
        if r.elapsed != "request" || !self.accepts_window(issued, expires, cut) {
            return None;
        }
        let life = expires
            .as_millisecond()
            .checked_sub(issued.as_millisecond())?;
        let wall = expires.as_millisecond().checked_sub(cut.as_millisecond())?;
        let max = Duration::from_millis(r.max_elapsed_ms?.min(life).try_into().ok()?);
        let left = max
            .checked_sub(elapsed)?
            .min(Duration::from_millis(wall.try_into().ok()?));
        (!left.is_zero()).then_some(left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor_snapshot_and_revoke_use_the_receiving_cut_without_expiry_grace() {
        let stamp = |ms| Timestamp::from_millisecond(ms).unwrap();
        for scenario in [
            Scenario::ActorNewService,
            Scenario::RealmSnapshot,
            Scenario::DeviceRevoke,
        ] {
            assert!(scenario.accepts_at(stamp(30_000), stamp(0)));
            assert!(!scenario.accepts_at(stamp(30_001), stamp(0)));
        }
        assert!(Scenario::DeviceRevoke.accepts_window(stamp(-60_000), stamp(1), stamp(0)));
        assert!(!Scenario::DeviceRevoke.accepts_window(stamp(-60_000), stamp(0), stamp(0)));
        assert!(!Scenario::DeviceRevoke.accepts_window(stamp(1), stamp(1), stamp(0)));
    }

    #[test]
    fn request_budget_is_not_an_expiry_grace() {
        let stamp = |ms| Timestamp::from_millisecond(ms).unwrap();
        let realm = Scenario::RealmCurrentAssertion;
        for (delta, accepted) in [
            (525, true),
            (30000, true),
            (30001, false),
            (-59999, true),
            (-60000, false),
        ] {
            assert_eq!(
                realm.accepts_window(stamp(delta), stamp(delta + 60000), stamp(0)),
                accepted
            );
        }
        let remaining = |life, ms| {
            realm.remaining_ms(stamp(0), stamp(life), stamp(0), Duration::from_millis(ms))
        };
        assert_eq!(remaining(60000, 29999), Some(1));
        assert_eq!(remaining(60000, 30000), None);
        assert_eq!(
            realm.remaining(
                stamp(0),
                stamp(60000),
                stamp(0),
                Duration::from_micros(29999999)
            ),
            Some(Duration::from_micros(1))
        );
        assert_eq!(remaining(100, 100), None);
        assert_eq!(remaining(60001, 1), None);
        assert_eq!(remaining(0, 0), None);
        assert!(!Scenario::ErasureRecover.accepts_at(stamp(0), stamp(60000)));
        assert!(Scenario::ErasureRecover.accepts_at(stamp(0), stamp(59999)));
        assert!(Scenario::Dpop.accepts_at(stamp(30999), stamp(0)));
        assert!(!Scenario::Dpop.accepts_at(stamp(31000), stamp(999)));
    }
}
