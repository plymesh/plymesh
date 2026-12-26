//! BBR version 3, following draft-ietf-ccwg-bbr-07, whose names are used here.
//!
//! It measures how fast packets arrive and how long the way is, and sends accordingly,
//! instead of slowing down whenever something is lost.
//!
//! The draft still treats more than 2 % of loss as congestion. Some paths always lose more
//! than that, however slowly one sends. There are two changes for them:
//!
//! - At the start, loss is only a sign of congestion if sending faster does not make more
//!   packets arrive.
//! - When packets get lost, this side sometimes sends less than what has been arriving. What
//!   is lost then is a property of the path. Only what exceeds it is a sign of congestion.
//!
//! And one for others: after a test for more bandwidth went too far, the next one waits
//! until CUBIC would have recovered. With the draft's fixed times, connections that use
//! CUBIC keep little on paths with much bandwidth or a long round trip.

use std::collections::VecDeque;
use std::time::Duration;

use plymesh_proto::Time;

use super::{INITIAL_WINDOW, MSS};

const STARTUP_PACING_GAIN: f64 = 2.77;
const DRAIN_PACING_GAIN: f64 = 0.5;
const DOWN_PACING_GAIN: f64 = 0.9;
const UP_PACING_GAIN: f64 = 1.25;
const CWND_GAIN: f64 = 2.0;
const UP_CWND_GAIN: f64 = 2.25;
const PROBE_RTT_CWND_GAIN: f64 = 0.5;
/// This much on its way is more than fits onto the path, unless there are only few packets.
const FILLED: f64 = 1.25;
const FILLED_MIN: f64 = 10.0 * MSS;
/// The window is not smaller than this only because of loss while there is little to send.
const LIGHT_CWND_GAIN: f64 = 1.5;
const PACING_MARGIN: f64 = 0.99;
const LOSS_THRESHOLD: f64 = 0.02;
const STARTUP_FULL_LOSS_COUNT: u32 = 6;
const BETA: f64 = 0.7;
const HEADROOM: f64 = 0.15;
const MIN_CWND: f64 = 4.0 * MSS;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const EXTRA_ACKED_ROUNDS: u64 = 10;

/// On shorter round trips, what is seen depends more on when the computers get around to
/// looking at packets than on the path. So the rate is not measured over less time than this,
/// and as much data as fits into it may be on its way. Pacing still limits the rate.
const SHORT: Duration = Duration::from_millis(4);

/// Seconds between two tests for more bandwidth. The draft always waits for the minimum.
const MIN_PROBE_WAIT: f64 = 2.0;
const MAX_PROBE_WAIT: f64 = 10.0;
/// How fast CUBIC grows, see RFC 9438.
const CUBIC_C: f64 = 0.4;

/// Loss at the start that is congestion in any case.
const EXTREME_LOSS: f64 = 0.3;
const EXTREME_LOSS_MIN: f64 = 100.0 * MSS;
/// The path is never assumed to lose more than this without congestion.
const MAX_NOISE: f64 = 0.2;
/// How much must have been sent before its loss means anything, and how much is remembered.
const NOISE_MIN: f64 = 30.0 * MSS;
const NOISE_ENOUGH: f64 = 200.0 * MSS;
const NOISE_MEMORY: f64 = 1000.0 * MSS;
/// Without a new measurement, half of the assumed loss is forgotten in this time.
const NOISE_HALF_LIFE: Duration = Duration::from_secs(10);
/// To measure it, send this much slower than packets have arrived, but not too often.
const GENTLE_GAIN: f64 = 0.85;
const GENTLE_INTERVAL: Duration = Duration::from_secs(2);
const GENTLE_ROUNDS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Startup,
    Drain,
    Down,
    Cruise,
    Refill,
    Up,
    ProbeRtt,
}

/// What was known when a packet was sent.
#[derive(Debug, Clone, Copy, Default)]
pub struct Snapshot {
    delivered: u64,
    delivered_at: Time,
    first_sent: Time,
    app_limited: bool,
    /// Including the packet.
    in_flight: f64,
    lost: u64,
    /// Sent slowly, to measure how much gets lost without congestion.
    gentle: bool,
    /// Sent while testing how much the path takes.
    probing: bool,
}

/// What one acknowledgement tells.
#[derive(Debug, Clone, Copy, Default)]
struct Sample {
    newest: Option<(Time, u64)>,
    packet: Snapshot,
    send_elapsed: Duration,
    ack_elapsed: Duration,
    newly_acked: f64,
    /// Since the newest packet was sent.
    delivered: f64,
    lost: f64,
    /// Zero if it could not be measured.
    rate: f64,
}

/// How much had been delivered at some time.
#[derive(Debug, Clone, Copy)]
struct Mark {
    at: Time,
    delivered: u64,
    /// The application did not always provide enough since then.
    app_limited: bool,
}

#[derive(Debug, Clone)]
pub struct Bbr {
    // Everything so far, in bytes.
    delivered: u64,
    lost: u64,
    delivered_at: Time,
    first_sent: Time,
    /// Up to this much delivered, the application did not provide enough.
    app_limited: u64,
    /// The same, but only if the application had nothing to send.
    idle_until: u64,
    sample: Sample,

    next_round: u64,
    round_start: bool,
    /// For measuring the rate if the round trip is short.
    marks: [Mark; 2],
    rounds: u64,
    rounds_since_up: u64,

    state: State,
    cwnd: f64,
    /// Before the round trip time was measured with a small one.
    prior_cwnd: f64,
    pacing_rate: f64,
    pacing_gain: f64,
    cwnd_gain: f64,
    /// The window was the limit in this round and in the previous one.
    cwnd_limited: [bool; 2],

    /// The highest in the previous and in the current cycle.
    bw_filter: [f64; 2],
    max_bw: f64,
    bw: f64,
    min_rtt: Option<Duration>,
    min_rtt_at: Time,
    min_rtt_expired: bool,
    probe_rtt_cwnd: f64,
    probe_rtt_done_at: Option<Time>,
    probe_rtt_round_done: bool,
    idle_restart: bool,

    extra_acked_start: Time,
    extra_acked_delivered: f64,
    /// Rounds with decreasing values.
    extra_acked: VecDeque<(u64, f64)>,

    full_bw: f64,
    full_bw_count: u32,
    full_bw_now: bool,
    full_bw_reached: bool,
    drain_start_round: u64,
    /// The share that got lost when this ended the start.
    ended_by_loss: Option<f64>,
    /// Started again since it is known how much the path loses.
    restarted: bool,

    // Limits learned from loss.
    bw_shortterm: f64,
    inflight_shortterm: f64,
    inflight_longterm: f64,
    loss_in_round: bool,
    loss_events: u32,
    loss_round: u64,
    loss_round_start: bool,
    /// Bytes that got lost although they were not sent to test the path.
    lost_unprovoked: u64,
    /// `delivered` and `lost_unprovoked` when this round of losses began.
    loss_round_base: (u64, u64),
    bw_latest: f64,
    inflight_latest: f64,

    cycle_start: Time,
    probe_wait: Duration,
    /// The number of rounds does not matter then.
    probe_late: bool,
    up_rounds: u32,
    up_acked: f64,
    up_acked_per_increase: f64,
    check_probe_loss: bool,
    probe_stopping: bool,
    probe_too_high: bool,
    probe_precautionary: bool,

    // Loss without congestion.
    noise: f64,
    noise_at: Time,
    round_min_rtt: Duration,
    /// Nothing had to wait in the last round.
    no_queue: bool,
    /// How fast packets arrived in the last rounds, if there was enough to send in all of them.
    arrival_rates: [f64; 3],
    /// Send at most this fast until so much was delivered.
    gentle: Option<(f64, u64)>,
    /// The next time is not before this time and round, and only if more was lost than
    /// this.
    gentle_after: (Time, u64, u64),
    /// Bytes sent meanwhile that arrived, and that got lost.
    gentle_counts: (f64, f64),
    gentle_seen: f64,
}

/// For [`Bbr::short_window`], in round trips. This is also what a search for more speed needs.
const SHORT_WINDOW: f64 = 1.25;

impl Bbr {
    pub fn new(now: Time) -> Self {
        Self {
            delivered: 0,
            lost: 0,
            delivered_at: now,
            first_sent: now,
            app_limited: 0,
            idle_until: 0,
            sample: Sample::default(),
            next_round: 0,
            round_start: false,
            marks: [Mark { at: now, delivered: 0, app_limited: false }; 2],
            rounds: 0,
            rounds_since_up: 0,
            state: State::Startup,
            cwnd: INITIAL_WINDOW,
            prior_cwnd: 0.0,
            pacing_rate: STARTUP_PACING_GAIN * INITIAL_WINDOW / 1e-3,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: CWND_GAIN,
            cwnd_limited: [false; 2],
            bw_filter: [0.0; 2],
            max_bw: 0.0,
            bw: 0.0,
            min_rtt: None,
            min_rtt_at: now,
            min_rtt_expired: false,
            probe_rtt_cwnd: f64::INFINITY,
            probe_rtt_done_at: None,
            probe_rtt_round_done: false,
            idle_restart: false,
            extra_acked_start: now,
            extra_acked_delivered: 0.0,
            extra_acked: VecDeque::new(),
            full_bw: 0.0,
            full_bw_count: 0,
            full_bw_now: false,
            full_bw_reached: false,
            drain_start_round: 0,
            ended_by_loss: None,
            restarted: false,
            bw_shortterm: f64::INFINITY,
            inflight_shortterm: f64::INFINITY,
            inflight_longterm: f64::INFINITY,
            loss_in_round: false,
            loss_events: 0,
            loss_round: 0,
            loss_round_start: false,
            lost_unprovoked: 0,
            loss_round_base: (0, 0),
            bw_latest: 0.0,
            inflight_latest: 0.0,
            cycle_start: now,
            probe_wait: Duration::ZERO,
            probe_late: false,
            up_rounds: 0,
            up_acked: 0.0,
            up_acked_per_increase: f64::INFINITY,
            check_probe_loss: false,
            probe_stopping: false,
            probe_too_high: false,
            probe_precautionary: false,
            noise: 0.0,
            noise_at: now,
            round_min_rtt: Duration::MAX,
            no_queue: false,
            arrival_rates: [0.0; 3],
            gentle: None,
            gentle_after: (now, 0, 0),
            gentle_counts: (0.0, 0.0),
            gentle_seen: 0.0,
        }
    }

    pub fn window(&self) -> f64 {
        self.cwnd
    }

    /// Bytes per second that arrive, or zero if that is not known yet.
    pub fn bandwidth(&self) -> f64 {
        self.bw
    }

    /// Enough to use the path, and to notice if it can take a little more.
    pub fn short_window(&self) -> f64 {
        self.window().min(self.bdp(SHORT_WINDOW) + 3.0 * MSS)
    }

    /// Bytes per second.
    pub fn rate(&self) -> f64 {
        self.pacing_rate
    }

    // What happens to packets

    pub fn knows_speed(&self) -> bool {
        !matches!(self.state, State::Startup | State::Drain)
    }

    /// Starts the next test of how much the path takes now.
    pub fn probe_speed(&mut self) {
        if matches!(self.state, State::Down | State::Cruise) {
            self.start_refill();
        }
    }

    /// `in_flight` includes the packet.
    pub fn on_sent(&mut self, size: usize, in_flight: usize, now: Time) -> Snapshot {
        if in_flight == size {
            if self.app_limited > 0 {
                self.on_restart_from_idle(now);
            }
            (self.first_sent, self.delivered_at) = (now, now);
        }
        if in_flight as f64 + MSS > self.cwnd {
            self.cwnd_limited[0] = true;
        }
        Snapshot {
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent: self.first_sent,
            app_limited: self.app_limited > 0,
            in_flight: in_flight as f64,
            lost: self.lost,
            gentle: self.gentle.is_some(),
            probing: matches!(self.state, State::Startup | State::Up),
        }
    }

    pub fn on_packet_acked(&mut self, p: &Snapshot, at: Time, number: u64, size: usize, now: Time) {
        self.delivered += size as u64;
        self.delivered_at = now;
        if p.gentle {
            self.gentle_counts.0 += size as f64;
        }
        let s = &mut self.sample;
        s.newly_acked += size as f64;
        if s.newest.is_none_or(|newest| (at, number) > newest) {
            s.newest = Some((at, number));
            s.packet = *p;
            s.send_elapsed = at.saturating_sub(p.first_sent);
            s.ack_elapsed = now.saturating_sub(p.delivered_at);
            self.first_sent = at;
        }
    }

    /// A packet that was considered lost has arrived.
    pub fn on_late_packet(&mut self, size: usize) {
        self.lost = self.lost.saturating_sub(size as u64);
        self.delivered += size as u64;
    }

    pub fn on_packet_lost(&mut self, p: &Snapshot, size: usize, now: Time) {
        self.lost += size as u64;
        if p.gentle {
            self.gentle_counts.1 += size as f64;
        }
        if !self.loss_in_round {
            self.loss_round = self.delivered;
        }
        self.loss_in_round = true;
        // The reason for the others is gone.
        self.lost_unprovoked += if p.probing { 0 } else { size as u64 };
        self.loss_events += 1;
        if !self.check_probe_loss {
            return;
        }
        let lost = self.lost.saturating_sub(p.lost) as f64;
        if self.is_inflight_too_high(p.in_flight, lost) {
            // How much was on its way when losses became too many.
            let before = p.in_flight - size as f64;
            let share = LOSS_THRESHOLD + self.noise;
            let prefix = (share * before - (lost - size as f64)) / (1.0 - share);
            self.on_inflight_too_high((before + prefix).max(0.0), p.app_limited, now);
        }
    }

    /// Call after everything in an acknowledgement was reported, with what is still on its
    /// way.
    pub fn on_ack(&mut self, rtt: Option<Duration>, in_flight: usize, now: Time) {
        if self.sample.newest.is_none() {
            return;
        }
        if self.app_limited > 0 && self.delivered > self.app_limited {
            self.app_limited = 0;
        }
        if self.min_rtt.is_none()
            && let Some(rtt) = rtt
        {
            self.pacing_rate = STARTUP_PACING_GAIN * INITIAL_WINDOW / seconds(rtt);
        }
        let s = &mut self.sample;
        s.delivered = (self.delivered - s.packet.delivered.min(self.delivered)) as f64;
        s.lost = self.lost.saturating_sub(s.packet.lost) as f64;
        let interval = s.send_elapsed.max(s.ack_elapsed);
        if interval >= self.min_rtt.unwrap_or_default() && !interval.is_zero() {
            s.rate = s.delivered / interval.as_secs_f64();
        }
        // Packets noticed together seem to have arrived fast.
        let old = self.marks[0];
        let span = now.saturating_sub(old.at);
        if interval < SHORT && span >= SHORT / 2 {
            s.rate = (self.delivered - old.delivered) as f64 / span.as_secs_f64();
            s.packet.app_limited |= old.app_limited;
        }
        if now >= self.marks[1].at + SHORT / 2 {
            let app_limited = self.app_limited > 0;
            self.marks = [self.marks[1], Mark { at: now, delivered: self.delivered, app_limited }];
        }
        let in_flight = in_flight as f64;

        self.update_latest_delivery_signals();
        self.update_round();
        self.update_noise(rtt, now);
        self.update_max_bw();
        self.update_congestion_signals();
        self.update_ack_aggregation(now);
        self.check_full_bw_reached();
        self.check_startup_done();
        if self.state == State::Drain
            && (in_flight <= self.inflight(1.0) || self.rounds > self.drain_start_round + 3)
        {
            self.enter_probe_bw(now);
        }
        self.update_probe_bw_cycle_phase(in_flight, now);
        self.update_min_rtt(rtt, now);
        self.check_probe_rtt(in_flight, now);
        if self.loss_round_start {
            (self.bw_latest, self.inflight_latest) = (self.sample.rate, self.sample.delivered);
            self.loss_events = 0;
        }
        self.bw = self.max_bw.min(self.bw_shortterm);

        self.set_pacing_rate(self.pacing_gain);
        self.set_cwnd();
        if self.round_start {
            self.cwnd_limited = [false, self.cwnd_limited[0]];
        }
        self.sample = Sample::default();
    }

    /// There is nothing to send although the window has room.
    pub fn on_idle(&mut self, in_flight: usize) {
        if self.is_filled(in_flight as f64) {
            return;
        }
        self.app_limited = (self.delivered + in_flight as u64).max(1);
        self.idle_until = self.app_limited;
        self.marks.iter_mut().for_each(|mark| mark.app_limited = true);
    }

    /// Nothing got through for a long time, so the path may have become a different one.
    pub fn collapse(&mut self, now: Time) {
        *self = Self {
            delivered: self.delivered,
            lost: self.lost,
            next_round: self.delivered,
            marks: [Mark { at: now, delivered: self.delivered, app_limited: false }; 2],
            loss_round: self.delivered,
            lost_unprovoked: self.lost_unprovoked,
            loss_round_base: (self.delivered, self.lost_unprovoked),
            cwnd: MIN_CWND,
            noise: self.noise,
            gentle_counts: self.gentle_counts,
            gentle_seen: self.gentle_seen,
            ..Self::new(now)
        };
    }

    /// Whether so much is on its way that some of it waits on the path. Then the path is the
    /// limit even if the application has nothing more to send. It may be something like TCP,
    /// which would keep that queue forever.
    fn is_filled(&self, in_flight: f64) -> bool {
        !self.no_queue && in_flight >= FILLED_MIN && in_flight > self.bdp_of(self.max_bw, FILLED)
    }

    fn on_restart_from_idle(&mut self, now: Time) {
        self.idle_restart = true;
        self.gentle = None;
        self.extra_acked_start = now;
        if self.is_probe_bw() {
            self.set_pacing_rate(1.0);
        } else if self.state == State::ProbeRtt {
            self.check_probe_rtt_done(now);
        }
    }

    /// Whether the application had nothing to send within the last round trip.
    fn is_light(&self) -> bool {
        self.state != State::ProbeRtt && self.delivered <= self.idle_until
    }

    // Rounds

    fn update_round(&mut self) {
        self.round_start = self.sample.packet.delivered >= self.next_round;
        if self.round_start {
            self.start_round();
            self.rounds += 1;
            self.rounds_since_up += 1;
        }
    }

    fn start_round(&mut self) {
        self.next_round = self.delivered;
    }

    // Loss without congestion

    /// Learns how much is lost while this side sends less than what arrives anyway.
    fn update_noise(&mut self, rtt: Option<Duration>, now: Time) {
        self.round_min_rtt = self.round_min_rtt.min(rtt.unwrap_or(Duration::MAX));
        if !self.round_start {
            return;
        }
        let round_min_rtt = std::mem::replace(&mut self.round_min_rtt, Duration::MAX);
        let no_queue = self
            .min_rtt
            .is_some_and(|min| round_min_rtt <= min + min / 8 + Duration::from_millis(1));
        self.no_queue = no_queue;
        // Little arrives if there is little to send, which says nothing about the path.
        // What arrived before that may be long ago, when this side was still slow.
        if self.sample.packet.app_limited {
            self.arrival_rates = [0.0; 3];
        } else {
            self.arrival_rates.rotate_left(1);
            self.arrival_rates[2] = self.sample.rate;
        }

        if let Some((_, end)) = self.gentle {
            if self.delivered >= end || !no_queue {
                self.gentle = None;
            }
        } else if self.state == State::Cruise
            && no_queue
            && !self.sample.packet.app_limited
            && self.lost > self.gentle_after.2
            && (self.gentle_counts.0 + self.gentle_counts.1 < NOISE_ENOUGH
                || now >= self.gentle_after.0 && self.rounds >= self.gentle_after.1)
        {
            let rate = self.arrival_rates.iter().copied().fold(f64::INFINITY, f64::min);
            if rate > 0.0 {
                let amount = (3.0 * self.sample.delivered).max(NOISE_MIN);
                self.gentle = Some((GENTLE_GAIN * rate, self.delivered + amount as u64));
                self.gentle_after = (now + GENTLE_INTERVAL, self.rounds + GENTLE_ROUNDS, self.lost);
            }
        }

        let (arrived, lost) = &mut self.gentle_counts;
        let all = *arrived + *lost;
        if all >= NOISE_MIN && self.gentle_seen != all {
            self.noise = (*lost / all).min(MAX_NOISE);
            self.noise_at = now;
            self.gentle_seen = all;
            if all > NOISE_MEMORY {
                (*arrived, *lost) = (*arrived / 2.0, *lost / 2.0);
            }
            self.check_start_was_enough();
        } else if self.noise > 0.0 && now >= self.noise_at + NOISE_HALF_LIFE {
            self.noise /= 2.0;
            *lost /= 2.0;
            self.noise_at = now;
        }
    }

    /// Loss that is to be expected without congestion, allowing for chance.
    fn expected_loss(&self, sent: f64) -> f64 {
        let mean = self.noise * sent;
        mean + 2.0 * (mean * MSS).sqrt()
    }

    // Bandwidth

    fn update_max_bw(&mut self) {
        let s = &self.sample;
        if s.rate > 0.0 && (s.rate >= self.max_bw || !s.packet.app_limited) {
            self.bw_filter[1] = self.bw_filter[1].max(s.rate);
            self.max_bw = self.bw_filter[0].max(self.bw_filter[1]);
        }
    }

    fn advance_max_bw_filter(&mut self) {
        if self.bw_filter[1] == 0.0 {
            // Nothing was measured in this cycle.
            return;
        }
        self.bw_filter = [self.bw_filter[1], 0.0];
    }

    fn update_ack_aggregation(&mut self, now: Time) {
        let interval = now.saturating_sub(self.extra_acked_start).as_secs_f64();
        let mut expected = self.bw * interval;
        if self.extra_acked_delivered <= expected {
            self.extra_acked_delivered = 0.0;
            self.extra_acked_start = now;
            expected = 0.0;
        }
        self.extra_acked_delivered += self.sample.newly_acked;
        let extra = (self.extra_acked_delivered - expected).min(self.cwnd);
        let rounds = if self.full_bw_reached { EXTRA_ACKED_ROUNDS } else { 1 };
        while self.extra_acked.back().is_some_and(|(_, e)| *e <= extra) {
            self.extra_acked.pop_back();
        }
        self.extra_acked.push_back((self.rounds, extra));
        while self.extra_acked.front().is_some_and(|(r, _)| r + rounds < self.rounds) {
            self.extra_acked.pop_front();
        }
    }

    // Start

    fn reset_full_bw(&mut self) {
        (self.full_bw, self.full_bw_count, self.full_bw_now) = (0.0, 0, false);
    }

    fn check_full_bw_reached(&mut self) {
        if self.full_bw_now || !self.round_start || self.sample.packet.app_limited {
            return;
        }
        if self.sample.rate >= self.full_bw * 1.25 {
            self.reset_full_bw();
            self.full_bw = self.sample.rate;
            return;
        }
        self.full_bw_count += 1;
        self.full_bw_now = self.full_bw_count >= 3;
        self.full_bw_reached |= self.full_bw_now;
    }

    fn check_startup_done(&mut self) {
        self.check_startup_high_loss();
        if self.state == State::Startup && self.full_bw_reached {
            self.state = State::Drain;
            self.pacing_gain = DRAIN_PACING_GAIN;
            self.cwnd_gain = CWND_GAIN;
            self.drain_start_round = self.rounds;
        }
    }

    fn check_startup_high_loss(&mut self) {
        let s = self.sample;
        if self.full_bw_reached
            || !self.loss_round_start
            || self.loss_events < STARTUP_FULL_LOSS_COUNT
            || !self.is_inflight_too_high(s.packet.in_flight, s.lost)
            // Among few packets, many can be lost by chance.
            || s.packet.in_flight < NOISE_MIN
        {
            return;
        }
        // As long as more arrives when more is sent, the path is not full.
        let grows =
            s.rate >= self.full_bw * 1.25 || self.full_bw_count == 0 && !s.packet.app_limited;
        // If there is little to send and nothing has to wait, the path is not full either.
        let is_light = self.is_light() && self.no_queue;
        // Among few packets, many can be lost by chance.
        let extreme = s.lost >= EXTREME_LOSS * s.packet.in_flight.max(EXTREME_LOSS_MIN);
        if (grows || is_light) && !extreme {
            return;
        }
        self.ended_by_loss = Some(s.lost / s.packet.in_flight);
        self.full_bw_reached = true;
        self.inflight_longterm = self.bdp(1.0).max(self.inflight_latest);
    }

    /// Starts again if the start only ended because of loss that turned out to be normal, or
    /// may have ended because of it. Finding much more bandwidth takes very long otherwise.
    fn check_start_was_enough(&mut self) {
        let (arrived, lost) = self.gentle_counts;
        let known =
            !self.restarted && self.noise >= LOSS_THRESHOLD && arrived + lost >= NOISE_ENOUGH;
        if known || self.ended_by_loss.is_some_and(|share| share <= 3.0 * self.noise) {
            self.restarted |= known;
            self.ended_by_loss = None;
            self.gentle = None;
            self.reset_full_bw();
            self.full_bw_reached = false;
            self.inflight_longterm = f64::INFINITY;
            self.reset_shortterm_model();
            self.enter_startup();
        }
    }

    // Probing for bandwidth

    fn is_probe_bw(&self) -> bool {
        matches!(self.state, State::Down | State::Cruise | State::Refill | State::Up)
    }

    fn is_probing_bw(&self) -> bool {
        matches!(self.state, State::Startup | State::Refill | State::Up)
    }

    fn enter_probe_bw(&mut self, now: Time) {
        self.start_down(now);
    }

    fn start_down(&mut self, now: Time) {
        self.reset_congestion_signals();
        self.up_acked_per_increase = f64::INFINITY;
        // Different connections must not test the path at the same time.
        let mut x = u64::from(now.subsec_nanos()) ^ self.delivered << 20;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        self.rounds_since_up = x & 1;
        // If the last test went too far, others may have lost something as well. CUBIC needs
        // this long to recover from that.
        let recovery = (self.inflight_longterm / MSS * (1.0 - BETA) / CUBIC_C).cbrt();
        self.probe_late = self.probe_too_high && recovery > MIN_PROBE_WAIT;
        let wait = if self.probe_late { recovery.min(MAX_PROBE_WAIT) } else { MIN_PROBE_WAIT };
        self.probe_wait = Duration::from_secs_f64(wait) + Duration::from_millis((x >> 1) % 1000);
        self.cycle_start = now;
        self.probe_stopping = true;
        self.start_round();
        self.state = State::Down;
        (self.pacing_gain, self.cwnd_gain) = (DOWN_PACING_GAIN, CWND_GAIN);
    }

    fn start_cruise(&mut self) {
        self.state = State::Cruise;
        (self.pacing_gain, self.cwnd_gain) = (1.0, CWND_GAIN);
    }

    fn start_refill(&mut self) {
        self.reset_shortterm_model();
        (self.up_rounds, self.up_acked) = (0, 0.0);
        self.probe_precautionary = false;
        self.probe_stopping = false;
        self.gentle = None;
        self.start_round();
        self.state = State::Refill;
        (self.pacing_gain, self.cwnd_gain) = (1.0, CWND_GAIN);
    }

    fn start_up(&mut self) {
        self.start_round();
        self.reset_full_bw();
        self.full_bw = self.sample.rate;
        self.state = State::Up;
        (self.pacing_gain, self.cwnd_gain) = (UP_PACING_GAIN, UP_CWND_GAIN);
        self.raise_inflight_longterm_slope();
    }

    fn update_probe_bw_cycle_phase(&mut self, in_flight: f64, now: Time) {
        if !self.full_bw_reached || self.adapt_longterm_model() || !self.is_probe_bw() {
            return;
        }
        match self.state {
            State::Down | State::Cruise => {
                if self.is_time_to_probe(now) {
                    self.start_refill();
                } else if self.state == State::Down
                    && in_flight <= self.inflight_with_headroom()
                    && in_flight <= self.quantized(self.bdp_of(self.max_bw, 1.0))
                {
                    self.start_cruise();
                }
            }
            State::Refill if self.round_start => {
                self.check_probe_loss = true;
                self.start_up();
            }
            _ => {}
        }
        if self.state == State::Up && self.is_time_to_go_down(in_flight) {
            self.probe_too_high = false;
            self.start_down(now);
        }
    }

    fn is_time_to_probe(&self, now: Time) -> bool {
        let target = self.bdp(1.0).min(self.cwnd) / MSS;
        now > self.cycle_start + self.probe_wait
            || !self.probe_late && self.rounds_since_up as f64 >= target.min(63.0)
    }

    fn is_time_to_go_down(&mut self, in_flight: f64) -> bool {
        if self.probe_too_high && in_flight >= self.inflight_longterm {
            self.probe_precautionary = true;
            return true;
        }
        if self.is_cwnd_limited() && self.cwnd >= self.inflight_longterm {
            self.reset_full_bw();
            self.full_bw = self.sample.rate;
            return false;
        }
        self.full_bw_now
    }

    fn is_cwnd_limited(&self) -> bool {
        self.cwnd_limited[0] || self.cwnd_limited[1]
    }

    fn inflight_with_headroom(&self) -> f64 {
        let headroom = MSS.max(HEADROOM * self.inflight_longterm);
        match self.inflight_longterm.is_finite() {
            true => (self.inflight_longterm - headroom).max(MIN_CWND),
            false => f64::INFINITY,
        }
    }

    fn raise_inflight_longterm_slope(&mut self) {
        let growth = f64::from(1_u32 << self.up_rounds);
        self.up_rounds = (self.up_rounds + 1).min(30);
        self.up_acked_per_increase = (self.cwnd / growth).max(MSS);
    }

    fn probe_inflight_longterm_upward(&mut self) {
        if !self.is_cwnd_limited() || self.cwnd < self.inflight_longterm {
            return;
        }
        self.up_acked += self.sample.newly_acked;
        if self.up_acked >= self.up_acked_per_increase {
            let delta = (self.up_acked / self.up_acked_per_increase).floor();
            self.up_acked -= delta * self.up_acked_per_increase;
            self.inflight_longterm += delta * MSS;
        }
        if self.round_start {
            self.raise_inflight_longterm_slope();
        }
    }

    /// Returns whether another state was chosen.
    fn adapt_longterm_model(&mut self) -> bool {
        if self.probe_stopping && self.round_start {
            // This is the end of what was sent while testing.
            self.check_probe_loss = false;
            self.probe_stopping = false;
            if self.is_probe_bw() && !self.sample.packet.app_limited {
                self.advance_max_bw_filter();
            }
            if self.is_probe_bw() && self.probe_precautionary && !self.probe_too_high {
                self.start_refill();
                return true;
            }
        }
        let (in_flight, lost) = (self.sample.packet.in_flight, self.sample.lost);
        if !self.is_inflight_too_high(in_flight, lost) && self.inflight_longterm.is_finite() {
            self.inflight_longterm = self.inflight_longterm.max(in_flight);
            if self.state == State::Up {
                self.probe_inflight_longterm_upward();
            }
        }
        false
    }

    // Loss

    fn is_inflight_too_high(&self, in_flight: f64, lost: f64) -> bool {
        lost > in_flight * LOSS_THRESHOLD + self.expected_loss(in_flight)
    }

    fn on_inflight_too_high(&mut self, in_flight: f64, app_limited: bool, now: Time) {
        self.probe_too_high = true;
        self.check_probe_loss = false;
        if !app_limited {
            let target = self.bdp(1.0).min(self.cwnd);
            self.inflight_longterm = in_flight.max(target * BETA);
        }
        if self.state == State::Up {
            self.start_down(now);
        }
    }

    fn update_latest_delivery_signals(&mut self) {
        self.bw_latest = self.bw_latest.max(self.sample.rate);
        self.inflight_latest = self.inflight_latest.max(self.sample.delivered);
        self.loss_round_start = self.sample.packet.delivered >= self.loss_round;
        if self.loss_round_start {
            self.loss_round = self.delivered;
        }
    }

    fn reset_congestion_signals(&mut self) {
        (self.loss_in_round, self.loss_events) = (false, 0);
        (self.bw_latest, self.inflight_latest) = (0.0, 0.0);
    }

    fn update_congestion_signals(&mut self) {
        if !self.loss_round_start {
            return;
        }
        let (delivered, lost) = self.loss_round_base;
        let lost = (self.lost_unprovoked - lost) as f64;
        let sent = (self.delivered - delivered) as f64 + lost;
        self.loss_round_base = (self.delivered, self.lost_unprovoked);
        // The application sends less than it may, and nothing has to wait. Then this is probably
        // not congestion, and how much arrives only shows how much was sent. If the window
        // shrank to that, the application would have to wait more and more.
        let is_light = self.is_light() && self.no_queue && lost <= MAX_NOISE * sent;
        if !self.is_probing_bw() && lost > 0.0 {
            if is_light {
                let least = self.bdp_of(self.max_bw, LIGHT_CWND_GAIN);
                self.bw_shortterm = self.bw_shortterm.max(self.max_bw);
                self.inflight_shortterm = self.inflight_shortterm.max(least);
            } else if lost > self.expected_loss(sent) {
                if self.bw_shortterm.is_infinite() {
                    self.bw_shortterm = self.max_bw;
                }
                if self.inflight_shortterm.is_infinite() {
                    self.inflight_shortterm = self.cwnd;
                }
                self.bw_shortterm = self.bw_latest.max(BETA * self.bw_shortterm);
                self.inflight_shortterm = self.inflight_latest.max(BETA * self.inflight_shortterm);
            } else {
                // That was too slow by what the path loses anyway.
                self.bw_shortterm /= 1.0 - self.noise;
                self.inflight_shortterm /= 1.0 - self.noise;
            }
        }
        self.loss_in_round = false;
    }

    fn reset_shortterm_model(&mut self) {
        (self.bw_shortterm, self.inflight_shortterm) = (f64::INFINITY, f64::INFINITY);
    }

    fn enter_startup(&mut self) {
        self.state = State::Startup;
        (self.pacing_gain, self.cwnd_gain) = (STARTUP_PACING_GAIN, CWND_GAIN);
    }

    // Round trip time

    fn update_min_rtt(&mut self, rtt: Option<Duration>, now: Time) {
        if self.is_light()
            && let (Some(rtt), Some(min)) = (rtt, self.min_rtt)
            && rtt <= min + min / 8 + Duration::from_millis(1)
        {
            // There is no queue, although the window stayed as it is. The draft makes it
            // smaller nevertheless, which would delay what an application sends regularly.
            self.min_rtt_at = now;
        }
        self.min_rtt_expired = now > self.min_rtt_at + MIN_RTT_WINDOW;
        if self.min_rtt_expired {
            self.probe_rtt_cwnd = self.bdp(PROBE_RTT_CWND_GAIN);
        }
        if let Some(rtt) = rtt
            && (self.min_rtt.is_none_or(|min| rtt < min) || self.min_rtt_expired)
        {
            (self.min_rtt, self.min_rtt_at) = (Some(rtt), now);
        }
    }

    fn check_probe_rtt(&mut self, in_flight: f64, now: Time) {
        if self.state != State::ProbeRtt && self.min_rtt_expired && !self.idle_restart {
            self.prior_cwnd = self.cwnd;
            self.state = State::ProbeRtt;
            self.gentle = None;
            (self.pacing_gain, self.cwnd_gain) = (1.0, PROBE_RTT_CWND_GAIN);
            self.probe_rtt_done_at = None;
            self.probe_stopping = true;
            self.start_round();
        }
        if self.state == State::ProbeRtt {
            // Low rates mean nothing now.
            self.app_limited = (self.delivered + in_flight as u64).max(1);
            if self.probe_rtt_done_at.is_none() {
                if in_flight <= self.probe_rtt_cwnd() {
                    self.probe_rtt_done_at = Some(now + PROBE_RTT_DURATION);
                    self.probe_rtt_round_done = false;
                    self.start_round();
                }
            } else {
                self.probe_rtt_round_done |= self.round_start;
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(now);
                }
            }
        }
        if self.sample.delivered > 0.0 {
            self.idle_restart = false;
        }
    }

    fn check_probe_rtt_done(&mut self, now: Time) {
        if self.probe_rtt_done_at.is_none_or(|at| now <= at) {
            return;
        }
        self.min_rtt_at = now;
        self.cwnd = self.cwnd.max(self.prior_cwnd);
        self.reset_shortterm_model();
        if self.full_bw_reached {
            self.start_down(now);
            self.start_cruise();
        } else {
            self.enter_startup();
        }
    }

    // Results

    fn bdp_of(&self, bw: f64, gain: f64) -> f64 {
        self.min_rtt.map_or(INITIAL_WINDOW, |rtt| gain * bw * rtt.max(SHORT).as_secs_f64())
    }

    fn bdp(&self, gain: f64) -> f64 {
        self.bdp_of(self.bw, gain)
    }

    fn quantized(&self, inflight: f64) -> f64 {
        let quantum = (self.pacing_rate * 1e-3).clamp(2.0 * MSS, 65536.0);
        let up = if self.state == State::Up { 2.0 * MSS } else { 0.0 };
        inflight.max(quantum).max(MIN_CWND) + up
    }

    fn inflight(&self, gain: f64) -> f64 {
        self.quantized(self.bdp(gain))
    }

    fn set_pacing_rate(&mut self, gain: f64) {
        let mut rate = gain * self.bw * PACING_MARGIN;
        if let Some((limit, _)) = self.gentle {
            rate = rate.min(limit);
        }
        if rate > 0.0 && (self.full_bw_reached || rate > self.pacing_rate) {
            self.pacing_rate = rate;
        }
    }

    fn probe_rtt_cwnd(&self) -> f64 {
        self.bdp(PROBE_RTT_CWND_GAIN).min(self.probe_rtt_cwnd).max(MIN_CWND)
    }

    fn set_cwnd(&mut self) {
        let extra = self.extra_acked.front().map_or(0.0, |(_, e)| *e);
        let max_inflight = self.quantized(self.bdp(self.cwnd_gain) + extra);
        let grown = self.cwnd + self.sample.newly_acked;
        if self.full_bw_reached {
            self.cwnd = grown.min(max_inflight);
        } else if self.cwnd < max_inflight || (self.delivered as f64) < INITIAL_WINDOW {
            self.cwnd = grown;
        }
        self.cwnd = self.cwnd.max(MIN_CWND);
        if self.state == State::ProbeRtt {
            self.cwnd = self.cwnd.min(self.probe_rtt_cwnd());
        }
        let cap = match self.state {
            State::Down | State::Refill | State::Up => self.inflight_longterm,
            State::Cruise | State::ProbeRtt => self.inflight_with_headroom(),
            State::Startup | State::Drain => f64::INFINITY,
        };
        let mut cap = cap.min(self.inflight_shortterm).max(MIN_CWND);
        if self.min_rtt.is_some_and(|rtt| rtt < SHORT) {
            cap = cap.max(self.bdp(1.0));
        }
        self.cwnd = self.cwnd.min(cap);
    }
}

fn seconds(d: Duration) -> f64 {
    d.as_secs_f64().max(1e-5)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(50);

    /// Plays a sender that has `count` packets for each round trip, and loses some.
    struct Rounds {
        bbr: Bbr,
        now: Time,
        number: u64,
        round_trip: Duration,
    }

    impl Rounds {
        fn new() -> Self {
            Self { bbr: Bbr::new(Time::ZERO), now: Time::ZERO, number: 0, round_trip: RTT }
        }

        fn run(&mut self, count: usize, lost: impl Fn(u64) -> bool, idle: bool) {
            let size = MSS as usize;
            let packets: Vec<_> = (1..=count)
                .map(|i| {
                    let at = self.now + self.round_trip * i as u32 / count as u32 / 2;
                    (at, self.bbr.on_sent(size, i * size, at))
                })
                .collect();
            if idle {
                self.bbr.on_idle(count * size);
            }
            for (i, (at, p)) in packets.iter().enumerate() {
                self.number += 1;
                self.now = *at + self.round_trip;
                match lost(self.number) {
                    true => self.bbr.on_packet_lost(p, size, self.now),
                    false => self.bbr.on_packet_acked(p, *at, self.number, size, self.now),
                }
                self.bbr.on_ack(Some(self.round_trip), (count - 1 - i) * size, self.now);
            }
        }
    }

    #[test]
    fn loss_of_the_path_is_learned_and_forgotten() {
        let mut r = Rounds::new();
        (0..200).for_each(|_| r.run(50, |n| n % 10 == 0, false));
        assert!((0.07..0.13).contains(&r.bbr.noise), "{}", r.bbr.noise);

        // An interruption changes nothing about that, but the speed has to be found anew.
        let mut other = r.bbr.clone();
        other.collapse(r.now);
        assert_eq!(other.noise, r.bbr.noise);
        assert!(other.window() < INITIAL_WINDOW && other.state == State::Startup);

        (0..600).for_each(|_| r.run(50, |_| false, false));
        assert!(r.bbr.noise < 0.02, "{}", r.bbr.noise);
    }

    /// The application may need the full speed again at any time.
    #[test]
    fn nothing_is_measured_while_the_application_has_little_to_send() {
        let mut r = Rounds::new();
        (0..40).for_each(|_| r.run(50, |_| false, false));
        assert!(!r.bbr.arrival_rates.contains(&0.0));
        for _ in 0..400 {
            r.run(3, |n| n % 10 == 0, true);
            assert!(r.bbr.gentle.is_none());
        }
        // What was measured before may be wrong by now.
        assert_eq!(r.bbr.arrival_rates, [0.0; 3]);
    }

    /// Between two requests, for example. The pauses say nothing about the path.
    #[test]
    fn pauses_do_not_end_the_start() {
        let mut r = Rounds { round_trip: Duration::from_millis(1), ..Rounds::new() };
        for _ in 0..10 {
            (0..2).for_each(|_| r.run(40, |_| false, false));
            r.run(40, |_| false, true);
            assert_eq!(r.bbr.state, State::Startup);
            r.now += Duration::from_millis(20);
        }
    }

    #[test]
    fn it_starts_again_once_the_loss_of_the_path_is_known() {
        let mut r = Rounds::new();
        (0..5).for_each(|_| r.run(10, |_| false, false));
        assert_ne!(r.bbr.state, State::Startup);
        let mut starts = 0;
        for _ in 0..200 {
            let before = r.bbr.state;
            r.run(20, |n| n % 10 == 0, false);
            starts += usize::from(before != State::Startup && r.bbr.state == State::Startup);
        }
        assert_eq!(starts, 1);
    }

    #[test]
    fn late_packets_are_not_lost() {
        let mut r = Rounds::new();
        r.run(10, |n| n == 5, false);
        assert_eq!(r.bbr.lost, MSS as u64);
        r.bbr.on_late_packet(MSS as usize);
        assert_eq!((r.bbr.lost, r.bbr.delivered), (0, 10 * MSS as u64));
    }
}
