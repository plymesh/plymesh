//! Accepts handshakes from anyone while bounding what strangers can cost.
//!
//! A handshake from an address that has not proven to be genuine gets little
//! memory and never much more traffic than it sent. When too many are
//! pending, new ones must first return a cookie, which costs this side nothing to
//! remember.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::sync::Arc;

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

/// Bounds on unfinished handshakes. A source is an IPv4 address or an IPv6 /64.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// From unverified addresses, before cookies are required.
    pub unverified: usize,
    pub unverified_per_source: usize,
    /// In total. Further ones are ignored.
    pub pending: usize,
    pub pending_per_source: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { unverified: 256, unverified_per_source: 8, pending: 1024, pending_per_source: 64 }
    }
}

/// Decides on a verified initiator. Must return quickly.
pub type AcceptFn = Arc<dyn Fn(AttemptId, &NodeId) -> Decision + Send + Sync>;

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
        if !verified
            && (total.unverified >= limits.unverified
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
        if total.pending >= limits.pending || source.pending >= limits.pending_per_source {
            return None;
        }
        let (accept, id) = (self.accept.clone(), p.attempt);
        let accept = Box::new(move |peer: &NodeId| accept(id, peer));
        let handshake = Handshake::responder(self.config.clone(), accept).ok()?;
        Attempt::respond(handshake, id, verified, now).ok()
    }

    fn cookie(&self, remote: &Remote, id: AttemptId, period: u64) -> [u8; COOKIE_LEN] {
        let addr = remote.addr().to_string();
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
