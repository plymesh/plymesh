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

/// Challenges that can be sent at once, and further ones per second. The peer must not be
/// able to use this node for sending much to others.
const BURST: u32 = 100;
const RATE: u32 = 20;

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
    /// When all of the burst is available again.
    rested_at: Time,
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
        self.retry(|_| true, now);
    }

    /// The same for some of them.
    pub fn retry(&mut self, affected: impl Fn(&Remote) -> bool, now: Time) {
        let waiting = |t: &&mut Target| t.works_since.is_none() && affected(&t.remote);
        for t in self.targets.iter_mut().filter(waiting) {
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

    /// The next challenge for an address that is `wanted`, which also depends on whether it
    /// was not tried completely since something has changed.
    pub fn poll(&mut self, now: Time, wanted: impl Fn(&Remote, bool) -> bool) -> Option<Challenge> {
        if now < self.allowed_at() {
            return None;
        }
        for t in &mut self.targets {
            if t.works_since.is_some() || now < t.next || !wanted(&t.remote, t.failures == 0) {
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
            self.rested_at = self.rested_at.max(now) + Duration::from_secs(1) / RATE;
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

    pub fn next_wakeup(&self, wanted: impl Fn(&Remote, bool) -> bool) -> Option<Time> {
        let waiting = |t: &&Target| t.works_since.is_none() && wanted(&t.remote, t.failures == 0);
        let next = self.targets.iter().filter(waiting).map(|t| t.next).min();
        next.map(|at| at.max(self.allowed_at()))
    }

    fn allowed_at(&self) -> Time {
        self.rested_at.saturating_sub(Duration::from_secs(1) * (BURST - 1) / RATE)
    }

    pub fn remotes(&self) -> impl Iterator<Item = Remote> {
        self.targets.iter().map(|t| t.remote)
    }

    pub fn contains(&self, remote: &Remote) -> bool {
        self.targets.iter().any(|t| t.remote == *remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: Time = Duration::from_secs(1000);
    const MS: Duration = Duration::from_millis(1);

    fn remote(n: u16) -> Remote {
        Remote::Udp(([10, 0, 0, 1], n).into())
    }

    fn all(p: &mut Prober, now: Time) -> Vec<Challenge> {
        std::iter::from_fn(|| p.poll(now, |_, _| true)).collect()
    }

    /// Until nothing is sent for `time`.
    fn series(p: &mut Prober, now: &mut Time, time: Duration) -> Vec<Challenge> {
        let mut out = all(p, *now);
        while let Some(at) = p.next_wakeup(|_, _| true).filter(|at| *at < *now + time) {
            *now = at;
            out.extend(all(p, *now));
        }
        out
    }

    #[test]
    fn an_address_works_after_two_answers() {
        let mut p = Prober::default();
        p.add(remote(1), true, START);
        let [small] = all(&mut p, START)[..] else { panic!() };
        assert!(!small.large);
        // From elsewhere, or made up.
        assert_eq!(p.on_answer(remote(2), small.token, START), None);
        assert_eq!(p.on_answer(remote(1), small.token ^ 1, START), None);
        assert!(all(&mut p, START).is_empty());
        assert_eq!(p.on_answer(remote(1), small.token, START + 20 * MS), None);
        let [large] = all(&mut p, START + 20 * MS)[..] else { panic!() };
        assert!(large.large);
        // The first answer once more.
        assert_eq!(p.on_answer(remote(1), small.token, START + 21 * MS), None);
        assert!(all(&mut p, START + 21 * MS).is_empty());
        assert_eq!(p.on_answer(remote(1), large.token, START + 50 * MS), Some(30 * MS));
        assert_eq!(p.next_wakeup(|_, _| true), None);
    }

    #[test]
    fn late_answers_count() {
        let mut p = Prober::default();
        p.add(remote(1), true, START);
        let mut now = START;
        let sent = series(&mut p, &mut now, 2 * Duration::from_secs(1));
        assert_eq!(sent.len(), TRIES.len());
        assert_eq!(p.on_answer(remote(1), sent[5].token, now), None);
        let sent = series(&mut p, &mut now, 2 * Duration::from_secs(1));
        assert!(sent.iter().all(|c| c.large) && sent.len() == TRIES.len());
        assert!(p.on_answer(remote(1), sent[0].token, now).is_some());
    }

    #[test]
    fn addresses_that_never_work_are_tried_less_often() {
        let mut p = Prober::default();
        p.add(remote(1), true, START);
        let mut now = START;
        while now < START + Duration::from_secs(600) {
            assert!(series(&mut p, &mut now, 2 * Duration::from_secs(1)).len() <= TRIES.len());
            let next = p.next_wakeup(|_, _| true).unwrap();
            assert!(next <= now + MAX_PAUSE);
            now = next;
        }
        assert!(p.next_wakeup(|_, _| true).unwrap() + TRIES.len() as u32 * MS >= now);
        // Something new is a reason to start again at once.
        for restart in [Prober::restart, |p: &mut Prober, now| p.add(remote(1), true, now)] {
            series(&mut p, &mut now, 2 * Duration::from_secs(1));
            restart(&mut p, now);
            assert_eq!(all(&mut p, now).len(), 1);
        }
    }

    #[test]
    fn an_address_that_stopped_working_has_to_wait() {
        let mut p = Prober::default();
        p.add_working(remote(1), START);
        let mut now = START;
        for pause in [1, 2, 4, 8] {
            p.on_failed(&remote(1), now);
            // Packets from there do not change this.
            p.add(remote(1), false, now);
            assert_eq!(p.next_wakeup(|_, _| true), Some(now + pause * Duration::from_secs(1)));
            now += pause * Duration::from_secs(1);
            for _ in 0..2 {
                let c = all(&mut p, now)[0];
                p.on_answer(remote(1), c.token, now);
            }
            assert_eq!(p.next_wakeup(|_, _| true), None);
        }
        // After it worked for some time, this is forgotten.
        now += 2 * MAX_PAUSE;
        p.on_failed(&remote(1), now);
        assert_eq!(p.next_wakeup(|_, _| true), Some(now + Duration::from_secs(1)));
    }

    #[test]
    fn addresses_are_limited() {
        let mut p = Prober::default();
        (0..1000).for_each(|n| p.add(remote(n), false, START));
        assert_eq!(p.targets.len(), MAX_LEARNED);
        assert!(p.contains(&remote(999)));
        (2000..3000).for_each(|n| p.add(remote(n), true, START));
        assert_eq!(p.targets.len(), MAX_TARGETS);
        p.retain(|r| *r == remote(2000));
        assert_eq!(p.targets.len(), 1);
    }

    /// The peer can send new lists all the time.
    #[test]
    fn challenges_are_limited() {
        let mut p = Prober::default();
        let (mut sent, mut now) = (0, START);
        while now < START + Duration::from_secs(100) {
            (0..32).for_each(|n| p.add(remote(n), true, now));
            sent += all(&mut p, now).len();
            now += 10 * MS;
        }
        let allowed = (BURST + 100 * RATE) as usize;
        assert!(sent <= allowed && sent > allowed - 50, "{sent}");
        assert!(p.next_wakeup(|_, _| true).unwrap() > now - 10 * MS);
    }
}
