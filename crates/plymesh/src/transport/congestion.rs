//! How fast to send on a path: round trip time, congestion control and pacing.

mod bbr;

use std::time::Duration;

use plymesh_proto::{MAX_PACKET, Time};

use bbr::{Bbr, Snapshot};

const MSS: f64 = MAX_PACKET as f64;
const INITIAL_WINDOW: f64 = 10.0 * MSS;
const MIN_WINDOW: f64 = 2.0 * MSS;
/// CUBIC's constants.
const C: f64 = 0.4;
const BETA: f64 = 0.7;

/// Assumed before the first measurement.
const INITIAL_RTT: Duration = Duration::from_millis(200);
/// How long the peer may wait before it acknowledges.
pub const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// Precision of timers.
pub const GRANULARITY: Duration = Duration::from_millis(1);

#[derive(Debug, Clone)]
pub struct Rtt {
    smoothed: Option<Duration>,
    variation: Duration,
    latest: Duration,
    min: Duration,
}

impl Default for Rtt {
    fn default() -> Self {
        Self { smoothed: None, variation: INITIAL_RTT / 2, latest: INITIAL_RTT, min: Duration::MAX }
    }
}

impl Rtt {
    pub fn get(&self) -> Duration {
        self.smoothed.unwrap_or(INITIAL_RTT)
    }

    pub fn is_known(&self) -> bool {
        self.smoothed.is_some()
    }

    /// The shortest one, which does not include waiting behind other packets.
    pub fn min(&self) -> Duration {
        if self.smoothed.is_some() { self.min } else { INITIAL_RTT }
    }

    pub fn update(&mut self, latest: Duration, ack_delay: Duration) {
        self.latest = latest;
        self.min = self.min.min(latest);
        // The peer's delay may only explain what exceeds the minimum.
        let ack_delay = ack_delay.min(MAX_ACK_DELAY);
        let sample = if latest >= self.min + ack_delay { latest - ack_delay } else { latest };
        match self.smoothed {
            None => {
                self.smoothed = Some(sample);
                self.variation = sample / 2;
            }
            Some(s) => {
                self.variation = (self.variation * 3 + s.abs_diff(sample)) / 4;
                self.smoothed = Some((s * 7 + sample) / 8);
            }
        }
    }

    /// A packet is lost if one sent this much later was acknowledged.
    pub fn loss_delay(&self) -> Duration {
        (self.get().max(self.latest) * 9 / 8).max(GRANULARITY)
    }

    /// Time to wait for an acknowledgement before asking again.
    pub fn probe_timeout(&self) -> Duration {
        self.get() + (self.variation * 4).max(GRANULARITY) + MAX_ACK_DELAY
    }
}

/// How a connection finds out how fast it may send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Congestion {
    /// Measures how fast data arrives. Works well on paths that lose packets.
    #[default]
    Bbr,
    /// Slows down whenever something is lost, as most of the internet does.
    Cubic,
}

/// What to remember about a packet.
#[derive(Debug, Clone, Copy)]
pub struct Sent {
    pub number: u64,
    pub at: Time,
    pub size: usize,
    snapshot: Snapshot,
}

/// One of the algorithms, for one path. Sizes are in bytes.
#[derive(Debug, Clone)]
pub enum Controller {
    Bbr(Box<Bbr>),
    Cubic(Cubic),
}

impl Controller {
    pub fn new(kind: Congestion, now: Time) -> Self {
        match kind {
            Congestion::Bbr => Self::Bbr(Box::new(Bbr::new(now))),
            Congestion::Cubic => Self::Cubic(Cubic::default()),
        }
    }

    pub fn kind(&self) -> Congestion {
        match self {
            Self::Bbr(_) => Congestion::Bbr,
            Self::Cubic(_) => Congestion::Cubic,
        }
    }

    /// How much may be on its way.
    pub fn window(&self) -> usize {
        match self {
            Self::Bbr(b) => b.window() as usize,
            Self::Cubic(c) => c.window(),
        }
    }

    /// The same if hardly anything should wait on the way. This costs some speed if the path
    /// does not deliver steadily.
    pub fn short_window(&self) -> usize {
        match self {
            Self::Bbr(b) if b.knows_speed() => b.short_window() as usize,
            _ => self.window(),
        }
    }

    /// Bytes per second that the path can take, as far as is known.
    pub fn bandwidth(&self, rtt: Duration) -> f64 {
        let window = self.window() as f64 / rtt.max(GRANULARITY).as_secs_f64();
        match self {
            // The window is usually twice as large as necessary. While the application sends
            // little, only this tells how much would be possible.
            Self::Bbr(b) if b.bandwidth() > 0.0 => b.bandwidth().max(window / 2.0),
            _ => window,
        }
    }

    /// Whether the first search for the speed of the path is over.
    pub fn knows_speed(&self) -> bool {
        match self {
            Self::Bbr(b) => b.knows_speed(),
            Self::Cubic(c) => !c.in_slow_start(),
        }
    }

    /// Tests soon whether the path can take more, if the algorithm does not always do so.
    pub fn probe_speed(&mut self) {
        if let Self::Bbr(b) = self {
            b.probe_speed();
        }
    }

    /// Bytes per second to send at.
    pub fn rate(&self, rtt: Duration) -> f64 {
        match self {
            Self::Bbr(b) => b.rate(),
            Self::Cubic(c) => c.rate(rtt),
        }
    }

    /// `in_flight` includes the packet.
    pub fn on_sent(&mut self, number: u64, size: usize, in_flight: usize, now: Time) -> Sent {
        let snapshot = match self {
            Self::Bbr(b) => b.on_sent(size, in_flight, now),
            Self::Cubic(_) => Snapshot::default(),
        };
        Sent { number, at: now, size, snapshot }
    }

    /// `grow` tells whether this means that the window was large enough.
    pub fn on_packet_acked(&mut self, p: &Sent, grow: bool, rtt: Duration, now: Time) {
        match self {
            Self::Bbr(b) => b.on_packet_acked(&p.snapshot, p.at, p.number, p.size, now),
            Self::Cubic(c) if grow => c.on_ack(p.size, rtt, now),
            Self::Cubic(_) => {}
        }
    }

    /// A packet that was reported as lost was acknowledged.
    pub fn on_late_packet(&mut self, p: &Sent) {
        if let Self::Bbr(b) = self {
            b.on_late_packet(p.size);
        }
    }

    pub fn on_packet_lost(&mut self, p: &Sent, now: Time) {
        if let Self::Bbr(b) = self {
            b.on_packet_lost(&p.snapshot, p.size, now);
        }
    }

    /// Losses begin, at most once per round trip. Returns what [`undo`](Self::undo) needs.
    pub fn on_loss(&mut self) -> Option<Cubic> {
        let Self::Cubic(c) = self else { return None };
        let before = c.clone();
        c.on_loss();
        Some(before)
    }

    /// The losses since then were none.
    pub fn undo(&mut self, before: Cubic) {
        if let Self::Cubic(c) = self {
            c.undo(before);
        }
    }

    /// Call after everything in an acknowledgement was reported.
    pub fn on_ack(&mut self, rtt: Option<Duration>, in_flight: usize, now: Time) {
        if let Self::Bbr(b) = self {
            b.on_ack(rtt, in_flight, now);
        }
    }

    /// There is nothing to send although the window has room.
    pub fn on_idle(&mut self, in_flight: usize) {
        if let Self::Bbr(b) = self {
            b.on_idle(in_flight);
        }
    }

    /// Nothing got through for a long time.
    pub fn collapse(&mut self, now: Time) {
        match self {
            Self::Bbr(b) => b.collapse(now),
            Self::Cubic(c) => c.collapse(),
        }
    }
}

/// CUBIC, see RFC 9438.
#[derive(Debug, Clone)]
pub struct Cubic {
    window: f64,
    /// Slow start ends here.
    threshold: f64,
    /// Window before the last reduction.
    max: f64,
    /// What standard TCP would have.
    estimate: f64,
    epoch: Option<(Time, f64)>,
}

impl Default for Cubic {
    fn default() -> Self {
        Self {
            window: INITIAL_WINDOW,
            threshold: f64::INFINITY,
            max: 0.0,
            estimate: 0.0,
            epoch: None,
        }
    }
}

impl Cubic {
    pub fn window(&self) -> usize {
        self.window as usize
    }

    pub fn in_slow_start(&self) -> bool {
        self.window < self.threshold
    }

    pub fn on_ack(&mut self, bytes: usize, rtt: Duration, now: Time) {
        let bytes = bytes as f64;
        if self.in_slow_start() {
            self.window += bytes;
            return;
        }
        // In units of packets and seconds, as in the RFC.
        let (start, k) = *self.epoch.get_or_insert_with(|| {
            self.estimate = self.window;
            self.max = self.max.max(self.window);
            (now, ((self.max - self.window) / MSS / C).cbrt())
        });
        let t = (now + rtt).saturating_sub(start).as_secs_f64();
        let target = (C * (t - k).powi(3)).mul_add(MSS, self.max);
        let target = target.clamp(self.window, self.window * 1.5);
        self.estimate += 3.0 * (1.0 - BETA) / (1.0 + BETA) * MSS * bytes / self.window;
        self.window += (target - self.window) * bytes / self.window;
        self.window = self.window.max(self.estimate);
    }

    /// Packets got lost. Call at most once per round trip.
    pub fn on_loss(&mut self) {
        self.max = match self.window < self.max {
            // Leave room for others that are competing for the same path.
            true => self.window * (1.0 + BETA) / 2.0,
            false => self.window,
        };
        self.window = (self.window * BETA).max(MIN_WINDOW);
        self.threshold = self.window;
        self.epoch = None;
    }

    /// The losses since then were none.
    pub fn undo(&mut self, before: Self) {
        if self.window < before.window {
            *self = before;
        } else {
            self.threshold = self.threshold.max(before.threshold);
        }
    }

    /// Nothing got through for a long time.
    pub fn collapse(&mut self) {
        self.on_loss();
        self.window = MIN_WINDOW;
    }

    /// Bytes per second.
    pub fn rate(&self, rtt: Duration) -> f64 {
        let gain = if self.in_slow_start() { 2.0 } else { 1.25 };
        gain * self.window / rtt.as_secs_f64().max(1e-4)
    }
}

/// Spreads packets over the round trip, because bursts overflow queues on the way.
#[derive(Debug, Clone, Default)]
pub struct Pacer {
    /// Bytes that may be sent at once.
    tokens: f64,
    updated: Option<Time>,
}

impl Pacer {
    /// Timers are not precise, so this much may be sent at once.
    const INTERVAL: f64 = 0.002;

    /// Returns when to try again if the next packet has to wait.
    pub fn delay(&mut self, rate: f64, now: Time) -> Option<Time> {
        let burst = (rate * Self::INTERVAL).clamp(10.0 * MSS, 256.0 * MSS);
        let elapsed = self.updated.map(|at| now.saturating_sub(at).as_secs_f64());
        self.tokens = elapsed.map_or(burst, |t| (self.tokens + t * rate).min(burst));
        self.updated = Some(now);
        if self.tokens >= MSS {
            return None;
        }
        // Let some packets come together.
        let wait = (burst / 2.0 - self.tokens) / rate;
        Some(now + Duration::from_secs_f64(wait.min(1.0)).max(GRANULARITY / 4))
    }

    pub fn sent(&mut self, bytes: usize) {
        self.tokens -= bytes as f64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(100);

    #[test]
    fn window_follows_the_cubic_curve() {
        let mut c = Cubic { window: 1000.0 * MSS, ..Cubic::default() };
        c.on_loss();
        assert!((c.window / MSS - 700.0).abs() < 1.0);
        let k = (300.0_f64 / C).cbrt();
        let mut now = Time::ZERO;
        let mut at_k = 0.0;
        while now.as_secs_f64() < 2.0 * k {
            // One round trip with a full window.
            for _ in 0..10 {
                c.on_ack((c.window / 10.0) as usize, RTT, now);
                now += RTT / 10;
            }
            if at_k == 0.0 && now.as_secs_f64() >= k {
                at_k = c.window / MSS;
            }
        }
        assert!((980.0..1010.0).contains(&at_k), "back at the old maximum: {at_k}");
        let end = c.window / MSS;
        assert!((1230.0..1330.0).contains(&end), "then beyond: {end}");
    }

    #[test]
    fn slow_start_doubles_every_round_trip() {
        let mut c = Cubic::default();
        c.on_ack(c.window(), RTT, Time::ZERO);
        assert_eq!(c.window(), 20 * MAX_PACKET);
        c.collapse();
        assert_eq!(c.window(), 2 * MAX_PACKET);
        assert!(c.in_slow_start());
    }

    #[test]
    fn pacing_keeps_the_rate() {
        let (mut p, rate, mut now) = (Pacer::default(), 1e6, Time::ZERO);
        let mut sent = 0;
        while now < Duration::from_secs(1) {
            match p.delay(rate, now) {
                Some(at) => {
                    assert!(at > now);
                    now = at;
                }
                None => {
                    p.sent(MAX_PACKET);
                    sent += MAX_PACKET;
                }
            }
        }
        assert!((1_000_000..1_025_000).contains(&sent), "{sent}");
    }

    #[test]
    fn round_trip_time_is_smoothed() {
        let mut r = Rtt::default();
        r.update(RTT, Duration::ZERO);
        assert_eq!(r.get(), RTT);
        // The peer's own delay is not part of the path.
        r.update(RTT + MAX_ACK_DELAY, MAX_ACK_DELAY);
        assert_eq!(r.get(), RTT);
        r.update(RTT, Duration::from_secs(9));
        assert_eq!(r.get(), RTT, "implausible delays are ignored");
        r.update(2 * RTT, Duration::ZERO);
        assert_eq!(r.get(), RTT * 9 / 8);
    }
}
