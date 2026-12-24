//! Rate limiting.

use plymesh_proto::Time;

/// Smallest burst, enough for some packets even at low rates.
const MIN_BURST: f64 = 64.0 * 1024.0;

/// A token bucket.
#[derive(Debug, Clone)]
pub struct Bucket {
    /// Per second. Zero means unlimited.
    rate: f64,
    burst: f64,
    tokens: f64,
    updated: Time,
}

impl Bucket {
    /// For bytes, with a quarter of a second's worth as a burst.
    pub fn bytes(per_second: u64, now: Time) -> Self {
        let rate = per_second as f64;
        Self::new(rate, (rate / 4.0).max(MIN_BURST), now)
    }

    /// The same for bytes that have already passed such a limit elsewhere. Those that arrive
    /// a little closer together must not count twice.
    pub fn bytes_received(per_second: u64, now: Time) -> Self {
        let sent = Self::bytes(per_second, now);
        Self::new(sent.rate, 2.0 * sent.burst, now)
    }

    pub fn new(rate: f64, burst: f64, now: Time) -> Self {
        Self { rate, burst, tokens: burst, updated: now }
    }

    /// Changes the rate of a bucket for bytes. What was used stays used.
    pub fn set_rate(&mut self, per_second: u64, now: Time) {
        self.update(now);
        let used = if self.rate == 0.0 { 0.0 } else { self.burst - self.tokens };
        *self = Self::bytes(per_second, now);
        self.tokens -= used.min(self.burst);
    }

    fn update(&mut self, now: Time) {
        let elapsed = now.saturating_sub(self.updated).as_secs_f64();
        self.updated = self.updated.max(now);
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
    }

    /// Whether `amount` is available. Does not use it up.
    pub fn has(&mut self, amount: usize, now: Time) -> bool {
        self.update(now);
        self.rate == 0.0 || self.tokens >= amount as f64
    }

    /// Whether nothing was used lately.
    pub fn is_full(&mut self, now: Time) -> bool {
        self.update(now);
        self.rate == 0.0 || self.tokens >= self.burst
    }

    pub fn take(&mut self, amount: usize, now: Time) -> bool {
        let ok = self.has(amount, now);
        if ok && self.rate != 0.0 {
            self.tokens -= amount as f64;
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn enforces_the_average_rate() {
        let mut b = Bucket::bytes(1_000_000, Time::ZERO);
        let mut passed = 0;
        for ms in 0..10_000 {
            for _ in 0..5 {
                passed += 1000 * usize::from(b.take(1000, Duration::from_millis(ms)));
            }
        }
        assert!((10_000_000..=10_260_000).contains(&passed), "{passed}");
    }

    #[test]
    fn nothing_accumulates_while_idle() {
        let mut b = Bucket::bytes(1_000_000, Time::ZERO);
        let later = Duration::from_secs(3600);
        let passed = (0..10_000).filter(|_| b.take(1000, later)).count();
        assert_eq!(passed, 250);
    }

    #[test]
    fn what_was_used_stays_used_if_the_rate_changes() {
        let mut b = Bucket::bytes(1_000_000, Time::ZERO);
        assert!(b.is_full(Time::ZERO) && b.take(100_000, Time::ZERO) && !b.is_full(Time::ZERO));
        b.set_rate(2_000_000, Time::ZERO);
        assert!(!b.has(400_001, Time::ZERO) && b.has(400_000, Time::ZERO));
        b.set_rate(1_000_000, Time::ZERO);
        assert!(!b.has(150_001, Time::ZERO) && b.has(150_000, Time::ZERO));
        // Less than what was used.
        b.set_rate(100_000, Time::ZERO);
        assert!(!b.has(1, Time::ZERO));
        assert!(b.is_full(Duration::from_secs(1)));
        b.set_rate(0, Time::ZERO);
        assert!(b.take(usize::MAX, Time::ZERO) && b.is_full(Time::ZERO));
        b.set_rate(1_000_000, Time::ZERO);
        assert!(b.is_full(Time::ZERO));
    }

    #[test]
    fn zero_means_unlimited() {
        let mut b = Bucket::bytes(0, Time::ZERO);
        assert!((0..10_000).all(|_| b.take(1_000_000, Time::ZERO)));
    }
}
