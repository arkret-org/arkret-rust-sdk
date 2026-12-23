//! Local issuer-clock evidence. Never deserialize caller-supplied time bounds.
use std::time::Duration;

use arkret_canonical::Timestamp;
use jiff::SignedDuration;

/// One credential-bound sample with its verifier-measured round trip and
/// independently established conservative uncertainty bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuerTimeSample {
    pub evaluated_at: Timestamp,
    pub round_trip: Duration,
    pub rate_error_ppm: u32,
    pub sample_error_ms: u32,
}

impl IssuerTimeSample {
    /// Use only while the original monotonic observation remains continuous.
    /// Keep fractional units until the final outward rounding.
    pub fn interval(self, since_receipt: Duration) -> Option<IssuerTimeInterval> {
        let ppm = u128::from(self.rate_error_ppm);
        let elapsed = self.round_trip.checked_add(since_receipt)?;
        let low = since_receipt
            .as_nanos()
            .checked_mul(1_000_000u128.checked_sub(ppm)?)?
            / 1_000_000_000_000;
        let high = elapsed
            .as_nanos()
            .checked_mul(1_000_000 + ppm)?
            .div_ceil(1_000_000_000_000);
        let low = i64::try_from(low)
            .ok()?
            .checked_sub(i64::from(self.sample_error_ms))?;
        let high = i64::try_from(high)
            .ok()?
            .checked_add(i64::from(self.sample_error_ms))?;
        Some(IssuerTimeInterval {
            earliest: self
                .evaluated_at
                .checked_add(SignedDuration::from_millis(low))?,
            latest: self
                .evaluated_at
                .checked_add(SignedDuration::from_millis(high))?,
        })
    }
}

/// A closed interval for one fixed decision point, expressed in issuer UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuerTimeInterval {
    earliest: Timestamp,
    latest: Timestamp,
}

impl IssuerTimeInterval {
    /// Requires a currently valid direct synchronization guarantee. Zero error
    /// is appropriate only for the issuer's own clock.
    pub fn synchronized(now: Timestamp, error_ms: u64) -> Option<Self> {
        let margin = SignedDuration::from_millis(i64::try_from(error_ms).ok()?);
        Some(Self {
            earliest: now.checked_sub(margin)?,
            latest: now.checked_add(margin)?,
        })
    }

    /// Either source suffices. A conflict invalidates the observation and any
    /// associated cache entry; callers must not fall back to a single side.
    pub fn resolve(sample: Option<Self>, sync: Option<Self>) -> Option<Self> {
        match (sample, sync) {
            (Some(a), Some(b)) => {
                let earliest = a.earliest.max(b.earliest);
                let latest = a.latest.min(b.latest);
                (earliest <= latest).then_some(Self { earliest, latest })
            }
            (single, None) | (None, single) => single,
        }
    }

    pub fn earliest(self) -> Timestamp {
        self.earliest
    }
    pub fn latest(self) -> Timestamp {
        self.latest
    }

    /// None denotes an indeterminate result, including any boundary overlap.
    pub fn within(self, anchor: Timestamp, deadline: Timestamp) -> Option<bool> {
        if self.earliest < anchor || deadline < anchor {
            None
        } else if arkret_wire::ProtocolTimeToleranceScenario::SessionBudget
            .before_expiry(self.latest, deadline)
        {
            Some(true)
        } else if !arkret_wire::ProtocolTimeToleranceScenario::SessionBudget
            .before_expiry(self.earliest, deadline)
        {
            Some(false)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(ms: i64) -> Timestamp {
        Timestamp::from_millisecond(ms).unwrap()
    }
    fn sample(ms: i64, rtt: u64) -> IssuerTimeSample {
        IssuerTimeSample {
            evaluated_at: at(ms),
            round_trip: Duration::from_millis(rtt),
            rate_error_ppm: 0,
            sample_error_ms: 0,
        }
    }
    #[test]
    fn trusted_sources_and_boundary_overlaps() {
        let read = |a, b| IssuerTimeInterval::resolve(a, b)?.within(at(100000), at(110000));
        let sync = IssuerTimeInterval::synchronized(at(109250), 250);
        let short = sample(109000, 500).interval(Duration::ZERO);
        let long = sample(109000, 2000).interval(Duration::ZERO);
        assert_eq!(read(short, None), Some(true));
        assert_eq!(read(None, sync), Some(true));
        assert_eq!(read(long, sync), Some(true));
        assert_eq!(read(None, None), None);
        assert_eq!(
            read(short, IssuerTimeInterval::synchronized(at(110000), 1)),
            None
        );
        assert_eq!(read(long, None), None);
        assert_eq!(
            read(sample(109000, 1000).interval(Duration::ZERO), None),
            None
        );
        assert_eq!(
            read(sample(112000, 0).interval(Duration::ZERO), None),
            Some(false)
        );
        assert_eq!(
            read(None, IssuerTimeInterval::synchronized(at(102000), 3000)),
            None
        );
    }

    #[test]
    fn cached_elapsed_and_submillisecond_drift_round_outward() {
        let mut evidence = sample(109000, 500);
        evidence.rate_error_ppm = 1;
        let range = evidence.interval(Duration::from_millis(499)).unwrap();
        assert_eq!(range.earliest(), at(109498));
        assert_eq!(range.latest(), at(110000));
        assert_eq!(range.within(at(100000), at(110000)), None);
        assert_eq!(range.within(at(100000), at(100000)), Some(false));
    }
}
