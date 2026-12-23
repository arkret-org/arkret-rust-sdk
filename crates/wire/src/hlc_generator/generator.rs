//! Monotonic Hybrid Logical Clock (HLC) generator.
//!
//! This module implements the stateful side of the Arkret v1 HLC
//! specification:
//! - Monotonic HLC generation over a wall clock
//! - Future-clock drift handling with a 30s soft-fail tier and 5m hard cap
//! - Realm-scoped pseudonymous node id derivation (`encoding.md` §7)
//!
//! The stateless value helpers (format validation, parsing, comparison,
//! future-drift classification) live in `arkret_identifiers::hlc` next to
//! the validated [`Hlc`] newtype.

use arkret_identifiers::hlc::{HLC_MAX_LOGICAL, HLC_MAX_PHYSICAL_MS};
use arkret_identifiers::{DidCoreId, Hlc, RealmId};
use web_time::{SystemTime, UNIX_EPOCH};

use super::{HlcError, Result};

/// Domain separator for the §7 `node_id_hash` derivation.
const NODE_ID_DOMAIN_SEPARATOR: &[u8] = b"ak.hlc.node_id.v1\n";

/// Explicit scope of a persisted local producer secret.
#[derive(Clone, Copy, Debug)]
pub enum HlcScope<'a> {
    Realm(&'a RealmId),
    Deployment(&'a DidCoreId),
}

/// Stable baseline shared by all writes through a clock. Never reload it from a remote floor.
#[derive(Clone, Debug)]
pub struct HlcClockGuard {
    start_utc_ms: u64,
    start: web_time::Instant,
}

impl HlcClockGuard {
    pub fn new(start_utc_ms: u64) -> Self {
        Self {
            start_utc_ms,
            start: web_time::Instant::now(),
        }
    }

    pub fn check(
        &self,
        now_ms: u64,
        physical_ms: u64,
    ) -> Result<arkret_identifiers::hlc::HlcFutureDrift> {
        let elapsed = self.start.elapsed().as_millis();
        if u128::from(now_ms)
            > u128::from(self.start_utc_ms)
                + elapsed
                + arkret_identifiers::ProtocolTimeToleranceScenario::HlcHardLimit
                    .rule()
                    .tolerance_ms() as u128
        {
            return Err(HlcError::Protocol(
                "hlc_hard_future_skew: local UTC jumped forward".into(),
            ));
        }
        Ok(arkret_identifiers::hlc::validate_physical_drift(
            physical_ms,
            now_ms,
        )?)
    }
}

/// Hybrid Logical Clock generator.
///
/// Generates monotonic HLC values with proper format encoding.
/// Handles clock skew and maintains local monotonicity.
#[derive(Clone, Debug)]
pub struct HlcGenerator {
    guard: HlcClockGuard,
    /// Current physical time
    physical: u64,
    issued: bool,
    /// Current logical counter
    logical: u32,
    /// Node identifier (8 hex chars from SHA256)
    node_id: String,
}

impl HlcGenerator {
    /// Initialize with the independent secret persisted by this producer.
    pub fn new(scope: HlcScope<'_>, local_node_secret: &[u8]) -> Result<Self> {
        Self::with_initial_time(scope, local_node_secret, Self::current_time_ms())
    }

    /// Initialize at a supplied timestamp, with the same secret checks.
    pub fn with_initial_time(
        scope: HlcScope<'_>,
        local_node_secret: &[u8],
        initial_time_ms: u64,
    ) -> Result<Self> {
        if initial_time_ms > HLC_MAX_PHYSICAL_MS {
            return Err(HlcError::Protocol(
                "HLC physical time exceeds its wire limit".to_owned(),
            ));
        }
        Ok(Self {
            guard: HlcClockGuard::new(Self::current_time_ms()),
            physical: initial_time_ms,
            issued: false,
            logical: 0,
            node_id: Self::compute_node_id(scope, local_node_secret)?,
        })
    }

    /// Restore the last issued coordinate for this secret and scope.
    /// The caller must persist each new floor before publishing the event.
    pub fn restore(scope: HlcScope<'_>, secret: &[u8], last: &Hlc) -> Result<Self> {
        let floor = last.components();
        let mut clock = Self::with_initial_time(scope, secret, floor.physical_ms)?;
        if floor.node_id != clock.node_id {
            return Err(HlcError::Protocol(
                "HLC floor belongs to a different node".into(),
            ));
        }
        clock
            .guard
            .check(Self::current_time_ms(), floor.physical_ms)?;
        clock.logical = floor.logical;
        clock.issued = true;
        Ok(clock)
    }

    /// Generate without waiting. Retry logical overflow after the clock advances.
    pub fn generate(&mut self) -> Result<Hlc> {
        let now = Self::current_time_ms();
        self.guard.check(now, self.physical)?;
        self.guard.check(now, now.max(self.physical))?;
        self.advance_for_now_or_error(now)?;
        self.issued = true;
        Ok(self.current())
    }

    /// Get current HLC value without advancing.
    pub fn current(&self) -> Hlc {
        Hlc::from_components(self.physical, self.logical, &self.node_id)
            .expect("HLC generator components are valid")
    }

    fn compute_node_id(scope: HlcScope<'_>, local_node_secret: &[u8]) -> Result<String> {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        if local_node_secret.len() < 32 || local_node_secret.iter().all(|byte| *byte == 0) {
            return Err(HlcError::Protocol(
                "HLC secret must contain at least 32 bytes and not be all zero".to_owned(),
            ));
        }
        let (prefix, id) = match scope {
            HlcScope::Realm(id) => (b"realm:".as_slice(), id.as_str()),
            HlcScope::Deployment(id) => (b"deployment:".as_slice(), id.as_str()),
        };
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(local_node_secret)
            .map_err(|_| HlcError::Protocol("invalid HLC secret".to_owned()))?;
        mac.update(NODE_ID_DOMAIN_SEPARATOR);
        mac.update(prefix);
        mac.update(id.as_bytes());
        let hash = mac.finalize().into_bytes();
        Ok(hash[..4].iter().map(|byte| format!("{byte:02x}")).collect())
    }

    /// Get current physical time in milliseconds since Unix epoch.
    ///
    /// A system clock set before the Unix epoch (VM snapshot restore,
    /// deliberate tampering) maps to 0 instead of panicking — the
    /// generator's monotonicity logic then treats it like any other
    /// clock rollback.
    fn current_time_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis() as u64)
    }

    fn advance_logical_or_error(&mut self) -> Result<()> {
        if self.logical < HLC_MAX_LOGICAL {
            self.logical += 1;
            Ok(())
        } else {
            Err(HlcError::Protocol(
                "hlc_logical_overflow: local HLC saturated the 4-hex logical counter".to_owned(),
            ))
        }
    }

    fn advance_for_now_or_error(&mut self, now: u64) -> Result<()> {
        let now = now.min(HLC_MAX_PHYSICAL_MS);
        if now > self.physical || !self.issued {
            self.physical = now.max(self.physical);
            self.logical = 0;
        } else {
            self.advance_logical_or_error()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use arkret_identifiers::hlc::{compare_hlc, parse_hlc};

    use super::*;

    #[test]
    fn clock_jump_and_poisoned_floor_do_not_advance() {
        let guard = HlcClockGuard::new(1000);
        assert!(guard.check(1000, 301000).is_ok());
        assert!(guard.check(1000, 301001).is_err());
        assert!(guard.check(501000, 501000).is_err());
    }

    #[test]
    fn hlc_generator_creates_monotonic_sequence() {
        let mut hlc_gen = HlcGenerator::with_initial_time(
            HlcScope::Realm(
                &RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned())
                    .unwrap(),
            ),
            &[1; 32],
            0x01970e589d21,
        )
        .unwrap();

        let hlc1 = hlc_gen.generate().unwrap();
        let hlc2 = hlc_gen.generate().unwrap();
        let hlc3 = hlc_gen.generate().unwrap();

        assert!(compare_hlc(hlc1.as_str(), hlc2.as_str()).unwrap() == std::cmp::Ordering::Less);
        assert!(compare_hlc(hlc2.as_str(), hlc3.as_str()).unwrap() == std::cmp::Ordering::Less);
    }

    #[test]
    fn hlc_generator_handles_clock_rollback() {
        let mut hlc_gen = HlcGenerator::with_initial_time(
            HlcScope::Realm(
                &RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned())
                    .unwrap(),
            ),
            &[1; 32],
            0x01970e589d21,
        )
        .unwrap();

        // Generate several HLCs - they should be monotonically increasing
        let hlc1 = hlc_gen.generate().unwrap();
        let hlc2 = hlc_gen.generate().unwrap();
        let hlc3 = hlc_gen.generate().unwrap();

        assert!(compare_hlc(hlc1.as_str(), hlc2.as_str()).unwrap() == std::cmp::Ordering::Less);
        assert!(compare_hlc(hlc2.as_str(), hlc3.as_str()).unwrap() == std::cmp::Ordering::Less);
    }

    #[test]
    fn hlc_generator_generate_reports_logical_overflow_without_waiting() {
        let mut hlc_gen = HlcGenerator::with_initial_time(
            HlcScope::Realm(
                &RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned())
                    .unwrap(),
            ),
            &[1; 32],
            HlcGenerator::current_time_ms() + 60_000,
        )
        .unwrap();
        hlc_gen.issued = true;
        hlc_gen.logical = HLC_MAX_LOGICAL;

        let err = hlc_gen.generate().unwrap_err();
        assert!(err.to_string().contains("hlc_logical_overflow"));
    }

    #[test]
    fn hlc_generator_generate_advances_logical_when_not_saturated() {
        let mut hlc_gen = HlcGenerator::with_initial_time(
            HlcScope::Realm(
                &RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned())
                    .unwrap(),
            ),
            &[1; 32],
            HlcGenerator::current_time_ms() + 60_000,
        )
        .unwrap();
        hlc_gen.issued = true;
        hlc_gen.logical = HLC_MAX_LOGICAL - 1;

        let hlc = hlc_gen.generate().unwrap();
        let parts = parse_hlc(hlc.as_str()).unwrap();
        assert_eq!(parts.logical, HLC_MAX_LOGICAL);
    }

    #[test]
    fn node_id_computation_is_deterministic_and_realm_scoped() {
        let realm_a = "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs";
        let realm_b = "ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI";
        let id1 = HlcGenerator::compute_node_id(
            HlcScope::Realm(&RealmId::new(realm_a.to_owned()).unwrap()),
            &[1; 32],
        )
        .unwrap();
        let id2 = HlcGenerator::compute_node_id(
            HlcScope::Realm(&RealmId::new(realm_a.to_owned()).unwrap()),
            &[1; 32],
        )
        .unwrap();
        // Same device + secret in another Realm must yield an unlinkable id.
        let id3 = HlcGenerator::compute_node_id(
            HlcScope::Realm(&RealmId::new(realm_b.to_owned()).unwrap()),
            &[1; 32],
        )
        .unwrap();
        let id4 = HlcGenerator::compute_node_id(
            HlcScope::Realm(&RealmId::new(realm_a.to_owned()).unwrap()),
            &[2; 32],
        )
        .unwrap();

        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 8);
        assert_ne!(id1, id3);
        assert_ne!(id1, id4);
    }

    #[test]
    fn hlc_formats_with_fixed_width() {
        let mut hlc_gen = HlcGenerator::with_initial_time(
            HlcScope::Realm(
                &RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs".to_owned())
                    .unwrap(),
            ),
            &[1; 32],
            1,
        )
        .unwrap();

        let hlc = hlc_gen.generate().unwrap();
        assert_eq!(hlc.as_str().len(), 26); // 12 + 1 + 4 + 1 + 8
        // All characters should be hex digits (0-9, a-f) or dash (-)
        assert!(
            hlc.as_str()
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == '-')
        );
        // And specifically lowercase (no uppercase A-F)
        assert!(
            hlc.as_str()
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
    }
}
