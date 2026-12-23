//! Finds out at which addresses the peer can be reached.
//!
//! Both sides send challenges to all addresses they know of each other. Since they start
//! at about the same time, each opens its own NAT for the packets of the other. An
//! address works if the answer comes back from it, first to a small packet and then to
//! one of full size.

use std::time::Duration;

use plymesh_proto::Time;
use plymesh_proto::carrier::Remote;
use plymesh_proto::handshake::random_u64;

/// Milliseconds after each challenge of a series.
const TRIES: [u64; 6] = [100, 200, 300, 600, 1000, 1500];
/// Before the next series, at first.
const PAUSE: Duration = Duration::from_secs(5);
/// The same if the address worked before.
const PAUSE_AFTER_FAILURE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_secs(60);
const MAX_TARGETS: usize = 48;
/// Of these, addresses that were only seen on packets.
const MAX_LEARNED: usize = 8;

/// To be sent to an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    pub remote: Remote,
    pub token: u64,
    /// Fill the packet.
    pub large: bool,
}

#[derive(Debug)]
struct Target {
    remote: Remote,
    /// Not just seen on a packet.
    announced: bool,
    /// Challenges of this series, when they were sent, and whether they were large.
    sent: Vec<(u64, Time, bool)>,
    tries: usize,
    /// Small packets arrive.
    large: bool,
    next: Time,
    /// Series without success, or how often it stopped working, one after the other.
    failures: u32,
    works_since: Option<Time>,
    /// It stopped working, so packets from there do not mean much.
    on_hold: bool,
}

impl Target {
    fn restart(&mut self, now: Time) {
        self.sent.clear();
        (self.tries, self.large, self.next) = (0, false, now);
    }
}

pub fn pause(first: Duration, failures: u32) -> Duration {
    (first * (1 << failures.min(8))).min(MAX_PAUSE)
}

#[derive(Debug, Default)]
pub struct Prober {
    targets: Vec<Target>,
}

impl Prober {
    /// Adds an address. One that was announced is tried again at once.
    pub fn add(&mut self, remote: Remote, announced: bool, now: Time) {
        if let Some(t) = self.targets.iter_mut().find(|t| t.remote == remote) {
            // A packet from there shows that it is worth trying.
            let resting = t.tries == 0 && !t.large && !t.on_hold;
            if t.works_since.is_none() && (announced || resting) {
                t.restart(now);
            }
            if announced {
                (t.announced, t.failures) = (true, 0);
            }
            return;
        }
        let learned = |t: &Target| !t.announced && t.works_since.is_none();
        if !announced
            && self.targets.iter().filter(|t| learned(t)).count() >= MAX_LEARNED
            && let Some(i) = self.targets.iter().position(learned)
        {
            self.targets.remove(i);
        }
        if self.targets.len() < MAX_TARGETS {
            self.targets.push(Target {
                remote,
                announced,
                sent: Vec::new(),
                tries: 0,
                large: false,
                next: now,
                failures: 0,
                works_since: None,
                on_hold: false,
            });
        }
    }

    /// The path was found in another way.
    pub fn add_working(&mut self, remote: Remote, now: Time) {
        self.add(remote, false, now);
        if let Some(t) = self.targets.iter_mut().find(|t| t.remote == remote) {
            t.works_since = Some(now);
        }
    }

    /// Forgets addresses that do not work and for which `f` returns `false`.
    pub fn retain(&mut self, f: impl Fn(&Remote) -> bool) {
        self.targets.retain(|t| t.works_since.is_some() || f(&t.remote));
    }

    pub fn remove(&mut self, remote: &Remote) {
        self.targets.retain(|t| t.remote != *remote);
    }

    /// Something has changed, so addresses that did not work may do so now.
    pub fn restart(&mut self, now: Time) {
        for t in self.targets.iter_mut().filter(|t| t.works_since.is_none()) {
            t.failures = 0;
            t.restart(now);
        }
    }

    /// An address does not work any more.
    pub fn on_failed(&mut self, remote: &Remote, now: Time) {
        let Some(t) = self.targets.iter_mut().find(|t| t.remote == *remote) else { return };
        if t.works_since.take().is_some_and(|since| now >= since + MAX_PAUSE) {
            t.failures = 0;
        }
        t.restart(now + pause(PAUSE_AFTER_FAILURE, t.failures));
        t.failures += 1;
        t.on_hold = true;
    }

    /// The next challenge for an address that is `wanted`.
    pub fn poll(&mut self, now: Time, wanted: impl Fn(&Remote) -> bool) -> Option<Challenge> {
        for t in &mut self.targets {
            if t.works_since.is_some() || now < t.next || !wanted(&t.remote) {
                continue;
            }
            if t.tries == TRIES.len() {
                // Answers can still come.
                (t.tries, t.large, t.next) = (0, false, now + pause(PAUSE, t.failures));
                t.failures += 1;
                continue;
            }
            if t.tries == 0 {
                t.on_hold = false;
                t.sent.clear();
            }
            let token = random_u64().ok()?;
            t.sent.push((token, now, t.large));
            t.next = now + Duration::from_millis(TRIES[t.tries]);
            t.tries += 1;
            return Some(Challenge { remote: t.remote, token, large: t.large });
        }
        None
    }

    /// Returns the round trip time if the address is now known to work.
    pub fn on_answer(&mut self, from: Remote, token: u64, now: Time) -> Option<Duration> {
        let t = self.targets.iter_mut().find(|t| t.remote == from)?;
        let (_, at, large) = *t.sent.iter().find(|(sent, ..)| *sent == token)?;
        if !large {
            t.restart(now);
            t.large = true;
            return None;
        }
        t.sent.clear();
        t.works_since = Some(now);
        Some(now.saturating_sub(at))
    }

    pub fn next_wakeup(&self, wanted: impl Fn(&Remote) -> bool) -> Option<Time> {
        let waiting = |t: &&Target| t.works_since.is_none() && wanted(&t.remote);
        self.targets.iter().filter(waiting).map(|t| t.next).min()
    }

    pub fn contains(&self, remote: &Remote) -> bool {
        self.targets.iter().any(|t| t.remote == *remote)
    }
}
