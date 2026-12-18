//! Framework-independent, capacity-bounded rate-limit mechanisms shared by Arkret services.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Shared fixed-window mechanism configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedWindowConfig {
    pub max_request_count: u64,
    pub window: Duration,
    pub max_entries: usize,
}

impl FixedWindowConfig {
    pub fn new(max_request_count: u64, window: Duration, max_entries: usize) -> Self {
        Self {
            max_request_count,
            window: window.max(Duration::from_millis(1)),
            max_entries: max_entries.max(1),
        }
    }
}

/// A denied key and the minimum time before it can be retried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimitRejection<K> {
    pub key: K,
    pub retry_after: Duration,
}

#[derive(Clone, Copy, Debug)]
struct FixedWindow {
    count: u64,
    started_at: Instant,
    duration: Duration,
}

struct FixedWindowState<K> {
    windows: HashMap<K, FixedWindow>,
    insertion_order: VecDeque<K>,
}

impl<K> Default for FixedWindowState<K> {
    fn default() -> Self {
        Self {
            windows: HashMap::new(),
            insertion_order: VecDeque::new(),
        }
    }
}

/// In-memory fixed-window limiter with an explicit key cap.
pub struct MemoryFixedWindowRateLimiter<K> {
    state: Mutex<FixedWindowState<K>>,
    config: FixedWindowConfig,
}

impl<K> MemoryFixedWindowRateLimiter<K>
where
    K: Clone + Eq + Hash,
{
    pub fn new(config: FixedWindowConfig) -> Self {
        Self {
            state: Mutex::new(FixedWindowState::default()),
            config,
        }
    }

    pub fn check(&self, key: K) -> Result<(), RateLimitRejection<K>> {
        self.check_with_config(key, self.config)
    }

    /// Check a key with the caller's current quota while retaining shared state.
    ///
    /// This supports services whose operator settings can be changed without
    /// rebuilding the limiter or discarding existing windows.
    pub fn check_with_config(
        &self,
        key: K,
        config: FixedWindowConfig,
    ) -> Result<(), RateLimitRejection<K>> {
        self.check_many_with_config(std::iter::once((key, 1, config)))
    }

    /// Atomically consume weighted units from multiple fixed-window keys.
    ///
    /// No counter is changed when any item would exceed its quota. This is
    /// useful for requests governed by several independent scopes.
    pub fn check_many_with_config<I>(&self, checks: I) -> Result<(), RateLimitRejection<K>>
    where
        I: IntoIterator<Item = (K, u64, FixedWindowConfig)>,
    {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.consume(Instant::now(), checks)
    }

    pub fn entry_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .windows
            .len()
    }
}

/// In-memory limiter for subjects that share one fixed window duration and key cap.
pub struct MemoryUniformWindowRateLimiter<K> {
    state: Mutex<FixedWindowState<K>>,
    window: Duration,
    max_entries: usize,
}

impl<K: Clone + Eq + Hash> MemoryUniformWindowRateLimiter<K> {
    pub fn new(window: Duration, max_entries: usize) -> Self {
        Self {
            state: Mutex::new(FixedWindowState::default()),
            window: window.max(Duration::from_millis(1)),
            max_entries: max_entries.max(1),
        }
    }

    /// Atomically charge (key, units, quota) checks after reclaiming expired subjects.
    pub fn check_many<I>(&self, checks: I) -> Result<(), RateLimitRejection<K>>
    where
        I: IntoIterator<Item = (K, u64, u64)>,
    {
        self.check_many_with_clock(checks, Instant::now)
    }

    fn check_many_with_clock<I>(
        &self,
        checks: I,
        clock: impl FnOnce() -> Instant,
    ) -> Result<(), RateLimitRejection<K>>
    where
        I: IntoIterator<Item = (K, u64, u64)>,
    {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Take the timestamp under the lock so insertion order is also expiry order.
        let now = clock();
        while let Some(key) = state.insertion_order.front() {
            if now.duration_since(state.windows[key].started_at) < self.window {
                break;
            }
            state.evict_oldest();
        }
        state.consume(
            now,
            checks.into_iter().map(|(key, units, limit)| {
                (
                    key,
                    units,
                    FixedWindowConfig::new(limit, self.window, self.max_entries),
                )
            }),
        )
    }

    pub fn entry_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .windows
            .len()
    }
}

impl<K: Clone + Eq + Hash> FixedWindowState<K> {
    fn evict_oldest(&mut self) {
        if let Some(oldest) = self.insertion_order.pop_front() {
            self.windows.remove(&oldest);
        }
    }

    fn consume<I>(&mut self, now: Instant, checks: I) -> Result<(), RateLimitRejection<K>>
    where
        I: IntoIterator<Item = (K, u64, FixedWindowConfig)>,
    {
        let mut staged = HashMap::<K, (FixedWindow, usize)>::new();

        for (key, units, config) in checks {
            let mut window = staged
                .get(&key)
                .map(|(window, _)| *window)
                .or_else(|| self.windows.get(&key).copied())
                .unwrap_or(FixedWindow {
                    count: 0,
                    started_at: now,
                    duration: config.window,
                });
            if now.duration_since(window.started_at) >= config.window {
                window.count = 0;
                window.started_at = now;
            }
            let Some(total) = window
                .count
                .checked_add(units)
                .filter(|total| *total <= config.max_request_count)
            else {
                return Err(RateLimitRejection {
                    key,
                    retry_after: config
                        .window
                        .saturating_sub(now.duration_since(window.started_at)),
                });
            };
            window.count = total;
            window.duration = config.window;
            staged.insert(key, (window, config.max_entries));
        }

        let new_count = staged
            .keys()
            .filter(|key| !self.windows.contains_key(*key))
            .count();
        if new_count > 0 {
            let capacity = staged.values().map(|(_, cap)| *cap).min().unwrap_or(1);
            if self.windows.len().saturating_add(new_count) > capacity {
                // A new key cannot evict an active quota. Use the greater of
                // the previously observed duration and this request's window
                // to preserve counters across operator duration changes.
                let current_duration = staged
                    .values()
                    .map(|(window, _)| window.duration)
                    .max()
                    .unwrap_or_default();
                self.windows.retain(|key, window| {
                    staged.contains_key(key)
                        || now.duration_since(window.started_at)
                            < window.duration.max(current_duration)
                });
                self.insertion_order
                    .retain(|key| self.windows.contains_key(key));
                if self.windows.len().saturating_add(new_count) > capacity {
                    let key = staged
                        .keys()
                        .find(|key| !self.windows.contains_key(*key))
                        .unwrap()
                        .clone();
                    let retry_after = self
                        .windows
                        .values()
                        .map(|window| {
                            window
                                .duration
                                .max(current_duration)
                                .saturating_sub(now.duration_since(window.started_at))
                        })
                        .filter(|remaining| !remaining.is_zero())
                        .min()
                        .unwrap_or(current_duration);
                    return Err(RateLimitRejection { key, retry_after });
                }
            }
        }

        // Update the expiry order when a key enters a new window. This is
        // needed by the uniform limiter's front-of-queue expiry sweep.
        for (key, (window, _)) in staged {
            if let Some(old) = self.windows.get(&key) {
                if old.started_at != window.started_at {
                    self.insertion_order.retain(|existing| existing != &key);
                    self.insertion_order.push_back(key.clone());
                }
            } else {
                self.insertion_order.push_back(key.clone());
            }
            self.windows.insert(key, window);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_expiry_reclaims_only_elapsed_windows_and_rolls_back_rejected_batches() {
        let limiter = MemoryUniformWindowRateLimiter::new(Duration::from_secs(10), 4);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        limiter
            .check_many_with_clock([("early", 2, 2)], || at(0))
            .unwrap();
        limiter
            .check_many_with_clock([("later", 1, 2)], || at(4))
            .unwrap();
        let denied = limiter
            .check_many_with_clock([("early", 1, 2)], || at(9))
            .unwrap_err();
        assert_eq!(denied.retry_after, Duration::from_secs(1));
        let denied = limiter
            .check_many_with_clock([("new", 1, 1), ("later", 1, 2), ("later", 1, 2)], || at(10))
            .unwrap_err();
        assert_eq!(denied.key, "later");
        assert_eq!(denied.retry_after, Duration::from_secs(4));
        assert_eq!(limiter.entry_count(), 1);
        limiter
            .check_many_with_clock([("later", 1, 2)], || at(13))
            .unwrap();
        limiter
            .check_many_with_clock([("new", 1, 1)], || at(14))
            .unwrap();
        assert_eq!(limiter.entry_count(), 1);
    }

    #[test]
    fn uniform_capacity_preserves_active_quotas_and_atomic_charges() {
        let limiter = MemoryUniformWindowRateLimiter::new(Duration::from_secs(10), 2);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        limiter
            .check_many_with_clock([("old", 1, 2)], || at(0))
            .unwrap();
        limiter
            .check_many_with_clock([("middle", 1, 1)], || at(2))
            .unwrap();
        let denied = limiter
            .check_many_with_clock([("old", 1, 2), ("new", 1, 1)], || at(4))
            .unwrap_err();
        assert_eq!(denied.key, "new");
        assert_eq!(denied.retry_after, Duration::from_secs(6));
        // The rejected batch did not charge the existing key.
        limiter
            .check_many_with_clock([("old", 1, 2)], || at(5))
            .unwrap();
        assert!(
            limiter
                .check_many_with_clock([("old", 1, 2)], || at(6))
                .is_err()
        );
        limiter
            .check_many_with_clock([("new", 1, 1)], || at(10))
            .unwrap();
        let denied = limiter
            .check_many_with_clock([("middle", 1, 1)], || at(11))
            .unwrap_err();
        assert_eq!(denied.retry_after, Duration::from_secs(1));
        assert!(
            limiter
                .check_many_with_clock([("new", 1, 1)], || at(12))
                .is_err()
        );
    }

    #[test]
    fn per_key_checks_apply_the_current_config_even_after_the_original_duration() {
        let mut state = FixedWindowState::default();
        let start = Instant::now();
        let short = FixedWindowConfig::new(1, Duration::from_secs(5), 4);
        let long = FixedWindowConfig::new(1, Duration::from_secs(20), 4);
        state
            .consume(start, [("extended", 1, short), ("shortened", 1, long)])
            .unwrap();
        let later = start + Duration::from_secs(6);
        state.consume(later, [("unrelated", 1, short)]).unwrap();
        let denied = state.consume(later, [("extended", 1, long)]).unwrap_err();
        assert_eq!(denied.retry_after, Duration::from_secs(14));
        state.consume(later, [("shortened", 1, short)]).unwrap();
    }

    #[test]
    fn maximum_quota_still_rejects_an_extra_unit() {
        let limiter = MemoryUniformWindowRateLimiter::new(Duration::from_secs(10), 2);
        limiter.check_many([("full", u64::MAX, u64::MAX)]).unwrap();
        assert!(limiter.check_many([("full", 1, u64::MAX)]).is_err());
    }

    #[test]
    fn fixed_window_reports_retry_and_bounds_distinct_keys() {
        let limiter = MemoryFixedWindowRateLimiter::new(FixedWindowConfig::new(
            1,
            Duration::from_secs(30),
            1,
        ));
        assert!(limiter.check("a").is_ok());
        let rejection = limiter.check("a").unwrap_err();
        assert!(rejection.retry_after > Duration::ZERO);
        assert!(limiter.check("b").is_err());
        assert!(limiter.check("a").is_err());
        assert_eq!(limiter.entry_count(), 1);
    }

    #[test]
    fn fixed_window_batch_is_atomic_and_weighted() {
        let config = FixedWindowConfig::new(2, Duration::from_secs(30), 10);
        let limiter = MemoryFixedWindowRateLimiter::new(config);
        assert!(
            limiter
                .check_many_with_config([("a", 1, config), ("b", 2, config)])
                .is_ok()
        );
        assert!(
            limiter
                .check_many_with_config([("a", 1, config), ("b", 1, config)])
                .is_err()
        );
        assert!(limiter.check("a").is_ok());
    }
}
