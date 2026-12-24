//! Keeping to a rate that several connections share.

use std::time::Duration;

use plymesh_proto::Time;

/// What was not used can be made up for later, for example because a timer was late.
const CREDIT: Duration = Duration::from_millis(20);

/// Each packet gets the next free time, one after the other.
#[derive(Debug)]
pub struct Budget {
    /// Bytes per second.
    pub rate: f64,
    next: Time,
}

impl Budget {
    pub fn new(rate: f64) -> Self {
        Self { rate, next: Time::ZERO }
    }

    pub fn reserve(&mut self, size: usize, now: Time) -> Time {
        let at = self.next.max(now.saturating_sub(CREDIT));
        self.next = at + Duration::from_secs_f64(size as f64 / self.rate);
        at
    }

    pub fn correct(&mut self, bytes: i64, now: Time) {
        let time = Duration::from_secs_f64(bytes.unsigned_abs() as f64 / self.rate);
        self.next = match bytes < 0 {
            true => self.next.saturating_sub(time),
            false => self.next.max(now.saturating_sub(CREDIT)) + time,
        };
    }
}
