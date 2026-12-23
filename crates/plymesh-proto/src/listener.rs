//! Accepts handshakes from anyone while bounding what strangers can cost.
//!
//! A handshake from an address that has not proven to be genuine gets little
//! memory and never much more traffic than it sent. When too many are
//! pending, new ones must first return a cookie, which costs this side nothing to
//! remember.
//!
//! A genuine address may only start handshakes at a limited rate, because each takes
//! processor time. Packets above it are dropped before any expensive computation, and
//! the initiator tries again. False addresses do not count, so nobody can use up the
//! rate of somebody else.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use aws_lc_rs::rand::fill;

use crate::attempt::{Attempt, AttemptId, MAX_UNVERIFIED_FRAGMENTS};
use crate::carrier::Remote;
use crate::handshake::{Config, Decision, Established, Handshake};
use crate::identity::{NodeId, SecretKey};
use crate::packet::{COOKIE_LEN, DataHeader, HandshakePacket, Kind, Reset};
use crate::wire::Writer;
use crate::{Error, Time};

/// Cookies are valid for one to two periods.
const COOKIE_PERIOD_SECS: u64 = 10;

/// Bounds on handshakes. A source is an IPv4 address or an IPv6 /64.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Unfinished ones from unverified addresses, before cookies are required.
    pub unverified: usize,
    pub unverified_per_source: usize,
    /// New ones per second from verified addresses, at least 1. In total, this many
    /// can also come at once.
    pub rate: u32,
    /// The same for each source, where `pending_per_source` can come at once.
    pub rate_per_source: u32,
    /// Unfinished ones in total. Further ones are ignored.
    pub pending: usize,
    pub pending_per_source: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            unverified: 256,
            unverified_per_source: 8,
            rate: 500,
            rate_per_source: 20,
            pending: 1024,
            pending_per_source: 64,
        }
    }
}

/// Decides on a verified initiator and the application protocol it chose. Must return
/// quickly.
pub type AcceptFn = Arc<dyn Fn(AttemptId, &NodeId, &[u8]) -> Decision + Send + Sync>;

/// A handshake completed by a remote initiator.
#[derive(Debug)]
pub struct Accepted {
    pub remote: Remote,
    pub attempt: AttemptId,
    pub established: Established,
}

#[derive(Default, Clone, Copy)]
struct Count {
    pending: usize,
    unverified: usize,
}

/// How an attempt counts towards the limits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Unverified,
    Verified,
    Done,
}

impl Class {
    fn of(a: &Attempt) -> Self {
        match (a.is_done(), a.is_verified()) {
            (true, _) => Class::Done,
            (_, true) => Class::Verified,
            _ => Class::Unverified,
        }
    }
}

#[derive(Default)]
struct Counts {
    total: Count,
    sources: HashMap<[u8; 8], Count>,
}

impl Counts {
    fn source(&self, remote: &Remote) -> Count {
        self.sources.get(&remote.group()).copied().unwrap_or_default()
    }

    fn change(&mut self, remote: &Remote, class: Class, add: bool) {
        let source = self.sources.entry(remote.group()).or_default();
        for c in [&mut self.total, source] {
            let step = |n: &mut usize| *n = if add { *n + 1 } else { *n - 1 };
            if class != Class::Done {
                step(&mut c.pending);
            }
            if class == Class::Unverified {
                step(&mut c.unverified);
            }
        }
        if source.pending == 0 {
            self.sources.remove(&remote.group());
        }
    }
}

/// Limits how often something happens. Each event moves a point in time ahead by one
/// interval, and that point may be at most `burst` intervals away.
#[derive(Clone, Copy)]
struct Rate {
    interval: Duration,
    burst: u32,
}

impl Rate {
    fn new(per_second: u32, burst: u32) -> Self {
        Self { interval: Duration::from_secs(1) / per_second.max(1), burst: burst.max(1) }
    }

    fn allows(&self, used_until: Time, now: Time) -> bool {
        used_until.saturating_sub(now) + self.interval <= self.interval * self.burst
    }

    fn after(&self, used_until: Time, now: Time) -> Time {
        used_until.max(now) + self.interval
    }
}

/// Counts something expensive that verified addresses can cause, such as new handshakes.
pub struct Rates {
    total: Rate,
    per_source: Rate,
    used: Time,
    /// Only sources that have used some of their rate matter.
    sources: HashMap<[u8; 8], Time>,
    /// Number of sources at which to remove those that do not.
    cleanup_at: usize,
}

impl Rates {
    const MIN_CLEANUP: usize = 64;

    pub fn new(limits: &Limits) -> Self {
        let burst = limits.pending_per_source.try_into().unwrap_or(u32::MAX);
        Self {
            total: Rate::new(limits.rate, limits.rate),
            per_source: Rate::new(limits.rate_per_source, burst),
            used: Time::ZERO,
            sources: HashMap::new(),
            cleanup_at: Self::MIN_CLEANUP,
        }
    }

    /// Counts it if it is allowed.
    pub fn take(&mut self, remote: &Remote, now: Time) -> bool {
        let allowed = self.allow(remote, now);
        if allowed {
            self.count(remote, now);
        }
        allowed
    }

    fn allow(&self, remote: &Remote, now: Time) -> bool {
        let used = self.sources.get(&remote.group()).copied().unwrap_or_default();
        self.total.allows(self.used, now) && self.per_source.allows(used, now)
    }

    fn count(&mut self, remote: &Remote, now: Time) {
        self.used = self.total.after(self.used, now);
        if self.sources.len() >= self.cleanup_at {
            self.sources.retain(|_, used| *used > now);
            self.cleanup_at = (self.sources.len() * 2).max(Self::MIN_CLEANUP);
        }
        let used = self.sources.entry(remote.group()).or_default();
        *used = self.per_source.after(*used, now);
    }
}

type Key = (Remote, AttemptId);

struct Entry {
    attempt: Attempt,
    class: Class,
    wakeup: Time,
}

/// Runs the responder side of many handshakes. Performs no I/O.
pub struct Listener {
    config: Config,
    accept: AcceptFn,
    limits: Limits,
    cookie_key: hmac::Key,
    attempts: HashMap<Key, Entry>,
    counts: Counts,
    rates: Rates,
    /// Entries whose time no longer matches the attempt are stale.
    timers: BinaryHeap<Reverse<(Time, Key)>>,
    outgoing: VecDeque<(Remote, Vec<u8>)>,
}

impl Listener {
    pub fn new(config: Config, limits: Limits, accept: AcceptFn) -> Result<Self, Error> {
        let mut key = [0; 32];
        fill(&mut key)?;
        Ok(Self {
            config,
            accept,
            rates: Rates::new(&limits),
            limits,
            cookie_key: hmac::Key::new(hmac::HMAC_SHA256, &key),
            attempts: HashMap::new(),
            counts: Counts::default(),
            timers: BinaryHeap::new(),
            outgoing: VecDeque::new(),
        })
    }

    /// Unfinished handshakes.
    pub fn pending(&self) -> usize {
        self.counts.total.pending
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.attempts.is_empty() && self.counts.sources.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn remembered_sources(&self) -> usize {
        self.rates.sources.len()
    }

    /// Processes a packet, ignoring anything but handshakes of remote initiators.
    pub fn receive(&mut self, remote: Remote, packet: &[u8], now: Time) -> Option<Accepted> {
        let p = HandshakePacket::decode(packet).ok()?;
        if p.kind != Kind::FromInitiator {
            return None;
        }
        self.expire(now);
        let key = (remote, p.attempt);
        if !self.attempts.contains_key(&key) {
            let attempt = self.admit(&remote, &p, now)?;
            let class = Class::of(&attempt);
            if class != Class::Unverified {
                self.rates.count(&remote, now);
            }
            self.counts.change(&remote, class, true);
            self.attempts.insert(key, Entry { attempt, class, wakeup: Time::MAX });
        }
        let result = self.attempts.get_mut(&key)?.attempt.process(&p, packet.len(), now);
        self.update(key, now);
        let established = result.ok()??;
        Some(Accepted { remote, attempt: p.attempt, established })
    }

    /// Decides whether a new handshake may use memory.
    fn admit(&mut self, remote: &Remote, p: &HandshakePacket<'_>, now: Time) -> Option<Attempt> {
        // It must start at the beginning, and cannot know a token yet.
        let first = matches!(p.fragment, Some((n, _)) if n < MAX_UNVERIFIED_FRAGMENTS);
        if p.token != 0 || !first {
            return None;
        }
        let (limits, total, source) = (self.limits, self.counts.total, self.counts.source(remote));
        let verified = remote.is_verified() || self.check_cookie(remote, p.attempt, p.cookie, now);
        let allowed = self.rates.allow(remote, now);
        if !verified
            && (!allowed
                || total.unverified >= limits.unverified
                || source.unverified >= limits.unverified_per_source)
        {
            // Smaller than the packet that caused it.
            if self.outgoing.len() < limits.pending {
                let reply = HandshakePacket {
                    kind: Kind::Cookie,
                    attempt: p.attempt,
                    token: 0,
                    ack: 0,
                    cookie: &self.cookie(remote, p.attempt, period(now)),
                    fragment: None,
                };
                self.outgoing.push_back((*remote, reply.encode()));
            }
            return None;
        }
        if !allowed
            || total.pending >= limits.pending
            || source.pending >= limits.pending_per_source
        {
            return None;
        }
        let (accept, id) = (self.accept.clone(), p.attempt);
        let accept = Box::new(move |peer: &NodeId, alpn: &[u8]| accept(id, peer, alpn));
        let handshake = Handshake::responder(self.config.clone(), accept).ok()?;
        Attempt::respond(handshake, id, verified, now).ok()
    }

    fn cookie(&self, remote: &Remote, id: AttemptId, period: u64) -> [u8; COOKIE_LEN] {
        let addr = remote.to_string();
        let msg = Writer::new().var(addr.as_bytes()).u64(id).u64(period).finish();
        let tag = hmac::sign(&self.cookie_key, &msg);
        tag.as_ref()[..COOKIE_LEN].try_into().expect("tag is 32 bytes")
    }

    fn check_cookie(&self, remote: &Remote, id: AttemptId, cookie: &[u8], now: Time) -> bool {
        let current = period(now);
        !cookie.is_empty()
            && [Some(current), current.checked_sub(1)]
                .into_iter()
                .flatten()
                .any(|p| verify_slices_are_equal(&self.cookie(remote, id, p), cookie).is_ok())
    }

    /// Collects output, and brings limits and timers up to date.
    fn update(&mut self, key: Key, now: Time) {
        let Some(e) = self.attempts.get_mut(&key) else { return };
        while let Some(packet) = e.attempt.poll(now) {
            self.outgoing.push_back((key.0, packet));
        }
        let class = Class::of(&e.attempt);
        if class != e.class {
            if e.class == Class::Unverified {
                self.rates.count(&key.0, now);
            }
            self.counts.change(&key.0, e.class, false);
            self.counts.change(&key.0, class, true);
            e.class = class;
        }
        if e.attempt.is_expired(now) || e.attempt.is_drained() {
            self.counts.change(&key.0, class, false);
            self.attempts.remove(&key);
            return;
        }
        let wakeup = e.attempt.next_wakeup();
        if wakeup != e.wakeup {
            e.wakeup = wakeup;
            self.timers.push(Reverse((wakeup, key)));
        }
    }

    fn expire(&mut self, now: Time) {
        while let Some(Reverse((at, key))) = self.timers.peek().copied() {
            if at > now {
                break;
            }
            self.timers.pop();
            if self.attempts.get(&key).is_some_and(|e| e.wakeup == at) {
                self.update(key, now);
            }
        }
    }

    /// Next packet to send. Call until it returns `None`, after every
    /// [`receive`](Self::receive) and at [`next_wakeup`](Self::next_wakeup).
    pub fn poll(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        self.expire(now);
        self.outgoing.pop_front()
    }

    pub fn next_wakeup(&self) -> Option<Time> {
        self.timers.peek().map(|Reverse((at, _))| *at)
    }
}

fn period(now: Time) -> u64 {
    now.as_secs() / COOKIE_PERIOD_SECS
}

/// Answers a packet for a session this node does not have, for example because it
/// restarted. The peer can then reconnect at once instead of timing out.
///
/// Returns `None` if the packet is not one that should be answered. Callers should
/// limit how often they answer.
pub fn reset(key: &SecretKey, packet: &[u8]) -> Option<Vec<u8>> {
    let (header, ..) = DataHeader::decode(packet).ok()?;
    let reply = Reset::new(&header, &key.reset_token(header.session)).encode();
    // Strictly smaller, so that an exchange of resets always ends.
    (reply.len() < packet.len()).then_some(reply)
}
