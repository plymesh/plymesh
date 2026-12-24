//! A session with another relay.

use std::collections::VecDeque;
use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::Established;
use plymesh_proto::mesh::Quality;
use plymesh_proto::peering::Message;
use plymesh_proto::session::{PathId, Received, Session};

/// While waiting for the answer.
const PING_AGAIN: Duration = Duration::from_secs(1);
const MAX_PINGS: usize = 4;
/// Pings that count when measuring loss, more or less. It begins as if some had been
/// answered already, so that a single lost one is not much.
const MEMORY: f64 = 500.0;
const FIRST_SAMPLES: f64 = 100.0;

pub type Outgoing = VecDeque<(Remote, Vec<u8>)>;

pub struct Link {
    session: Session,
    path: PathId,
    pub remote: Remote,
    /// By this relay.
    pub initiated: bool,
    pub since: Time,
    next_ping: Time,
    nonce: u64,
    /// Pings without an answer.
    open: VecDeque<(u64, Time)>,
    round_trip_time: Option<Duration>,
    loss: f64,
    /// Answered or lost.
    samples: f64,
}

impl Link {
    pub fn new(remote: Remote, e: Established, initiated: bool, now: Time) -> Option<Self> {
        let mut session = e.session;
        let path = session.open_path().ok()?;
        Some(Self {
            session,
            path,
            remote,
            initiated,
            since: now,
            next_ping: now,
            nonce: 0,
            open: VecDeque::new(),
            round_trip_time: None,
            loss: 0.0,
            samples: FIRST_SAMPLES,
        })
    }

    pub fn is_for(&self, id: u64) -> bool {
        self.session.local_id() == id
    }

    pub fn open(&mut self, packet: &[u8], now: Time) -> Option<Received> {
        self.session.open(packet, now).ok()
    }

    pub fn on_reset(&mut self, packet: &[u8]) -> bool {
        self.session.on_reset(packet)
    }

    pub fn is_closed(&self, now: Time) -> bool {
        self.session.is_closed(now)
    }

    pub fn send(&mut self, msg: &Message, now: Time, out: &mut Outgoing) {
        let sealed = msg.encode().and_then(|m| self.session.seal(self.path, &m, now));
        out.extend(sealed.ok().map(|p| (self.remote, p)));
    }

    /// Sends what the session itself wants to send.
    pub fn flush(&mut self, now: Time, out: &mut Outgoing) {
        while let Ok(Some(p)) = self.session.poll(self.path, now) {
            out.push_back((self.remote, p));
        }
    }

    pub fn close(mut self, code: u16, now: Time, out: &mut Outgoing) {
        self.session.close(code);
        self.flush(now, out);
    }

    /// Nobody answers any more.
    pub fn is_dead(&self, now: Time) -> bool {
        self.is_closed(now) || now >= self.next_ping && self.open.len() >= MAX_PINGS
    }

    pub fn on_timers(&mut self, now: Time, out: &mut Outgoing) {
        if now >= self.next_ping {
            self.nonce += 1;
            self.open.push_back((self.nonce, now));
            self.next_ping = now + PING_AGAIN;
            self.send(&Message::Ping { nonce: self.nonce, padding: 0 }, now, out);
        }
        self.flush(now, out);
    }

    /// `interval` is the time between pings that are answered.
    pub fn on_pong(&mut self, nonce: u64, interval: Duration, now: Time) {
        let Some(i) = self.open.iter().position(|(n, _)| *n == nonce) else { return };
        let asked = self.open[i].1;
        // Those before were lost.
        for lost in std::iter::repeat_n(1.0, i).chain([0.0]) {
            self.samples = (self.samples + 1.0).min(MEMORY);
            self.loss += (lost - self.loss) / self.samples;
        }
        self.open.drain(..=i);
        let time = now.saturating_sub(asked);
        self.round_trip_time = Some(self.round_trip_time.map_or(time, |old| (old * 7 + time) / 8));
        if self.open.is_empty() {
            self.next_ping = asked + interval;
        }
    }

    pub fn round_trip_time(&self) -> Option<Duration> {
        self.round_trip_time
    }

    pub fn quality(&self) -> Option<Quality> {
        let micros = self.round_trip_time?.as_micros().try_into().unwrap_or(u32::MAX);
        Some(Quality { micros, loss: (self.loss * 10_000.0).round() as u16 })
    }

    pub fn next_wakeup(&self) -> Time {
        self.session.next_wakeup().map_or(self.next_ping, |at| at.min(self.next_ping))
    }
}
