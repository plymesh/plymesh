//! The ways to one other relay according to the plan, and which one works.
//!
//! The relay that sends packets checks the whole way by itself. So it notices every kind of
//! failure, and changes to the other route without waiting for the controller.

use std::collections::VecDeque;
use std::time::Duration;

use plymesh_proto::{RelayTag, Time};

/// Between probes of routes that are in use, and of others.
const BUSY_INTERVAL: Duration = Duration::from_millis(200);
const IDLE_INTERVAL: Duration = Duration::from_secs(5);
/// If a route does not work.
const RETRY: Duration = Duration::from_secs(1);
/// A route is in use for this long after a packet.
const IN_USE: Duration = Duration::from_secs(10);
/// Probes without an answer until a route has failed.
const MAX_LOST: usize = 3;
/// Before the best route is used again.
const STABLE: Duration = Duration::from_secs(10);

struct Route {
    between: Vec<RelayTag>,
    next_probe: Time,
    /// Probes without an answer.
    open: VecDeque<(u64, Time)>,
    round_trip_time: Option<Duration>,
    /// Since when it works, if it does.
    up_since: Option<Time>,
}

impl Route {
    /// How long an answer may take.
    fn patience(&self) -> Duration {
        let time = self.round_trip_time.unwrap_or(Duration::from_millis(300));
        time * 3 / 2 + Duration::from_millis(50)
    }

    fn late(&self, now: Time) -> usize {
        self.open.iter().filter(|(_, at)| now >= *at + self.patience()).count()
    }
}

#[derive(Default)]
pub struct Routes {
    all: Vec<Route>,
    active: usize,
    used: Option<Time>,
    nonce: u64,
}

/// A probe to send, and the relays on its way.
pub type Probe = (u64, Vec<RelayTag>);

impl Routes {
    /// Sets what the plan says, the best route first.
    pub fn set(&mut self, routes: &[Vec<RelayTag>], now: Time) {
        let old = std::mem::take(&mut self.all);
        let active = old.get(self.active).map(|r| r.between.clone());
        let mut old: Vec<_> = old.into_iter().collect();
        for between in routes {
            let known = old.iter().position(|r| r.between == *between);
            self.all.push(known.map(|i| old.swap_remove(i)).unwrap_or_else(|| Route {
                between: between.clone(),
                next_probe: now,
                open: VecDeque::new(),
                round_trip_time: None,
                up_since: None,
            }));
        }
        let same = self.all.iter().position(|r| Some(&r.between) == active.as_ref());
        self.active = same.unwrap_or(0);
        self.select(now);
    }

    /// The relays between this one and the other, on the route that is used.
    pub fn current(&self) -> Option<&[RelayTag]> {
        self.all.get(self.active).map(|r| r.between.as_slice())
    }

    pub fn is_up(&self) -> bool {
        self.all.get(self.active).is_some_and(|r| r.up_since.is_some())
    }

    pub fn round_trip_time(&self) -> Option<Duration> {
        self.all.get(self.active).filter(|r| r.up_since.is_some())?.round_trip_time
    }

    /// A packet is sent. Returns whether [`on_timers`](Self::on_timers) should be called now.
    pub fn on_used(&mut self, now: Time) -> bool {
        let was_used = self.is_used(now);
        self.used = Some(now);
        if !was_used {
            self.all.iter_mut().for_each(|r| r.next_probe = now);
        }
        !was_used
    }

    fn is_used(&self, now: Time) -> bool {
        self.used.is_some_and(|at| now < at + IN_USE)
    }

    pub fn on_answer(&mut self, nonce: u64, now: Time) {
        for r in &mut self.all {
            let Some(i) = r.open.iter().position(|(n, _)| *n == nonce) else { continue };
            let time = now.saturating_sub(r.open[i].1);
            r.round_trip_time = Some(r.round_trip_time.map_or(time, |old| (old * 7 + time) / 8));
            r.open.drain(..=i);
            r.up_since.get_or_insert(now);
        }
        self.select(now);
    }

    /// There is a connection to a relay. `is_first` tells whether routes begin with it.
    pub fn on_connected(&mut self, is_first: impl Fn(&[RelayTag]) -> bool, now: Time) {
        let affected = self.all.iter_mut().filter(|r| r.up_since.is_none() && is_first(&r.between));
        affected.for_each(|r| r.next_probe = now);
    }

    /// The connection to a relay has ended. `is_first` tells whether routes begin with it.
    pub fn on_lost(&mut self, is_first: impl Fn(&[RelayTag]) -> bool, now: Time) {
        for r in self.all.iter_mut().filter(|r| is_first(&r.between)) {
            r.up_since = None;
            r.open.clear();
        }
        self.select(now);
    }

    pub fn on_timers(&mut self, now: Time) -> Vec<Probe> {
        let is_used = self.is_used(now);
        let mut probes = Vec::new();
        for r in self.all.iter_mut().filter(|r| now >= r.next_probe) {
            if r.late(now) >= MAX_LOST {
                r.up_since = None;
                r.open.clear();
            }
            self.nonce += 1;
            r.open.push_back((self.nonce, now));
            if r.open.len() > 64 {
                r.open.pop_front();
            }
            let interval = match r.up_since {
                _ if is_used => BUSY_INTERVAL,
                // One that seems to fail is worth a closer look.
                Some(_) if r.late(now) > 0 => BUSY_INTERVAL,
                Some(_) => IDLE_INTERVAL,
                None => RETRY,
            };
            r.next_probe = now + interval;
            probes.push((self.nonce, r.between.clone()));
        }
        self.select(now);
        probes
    }

    fn select(&mut self, now: Time) {
        let is_up = |r: &Route| r.up_since.is_some();
        let is_stable = |r: &Route| r.up_since.is_some_and(|since| now >= since + STABLE);
        if !self.is_up() {
            self.active = self.all.iter().position(is_up).unwrap_or(self.active);
        } else if self.all.first().is_some_and(is_stable) {
            self.active = 0;
        }
    }

    pub fn next_wakeup(&self) -> Time {
        self.all.iter().map(|r| r.next_probe).fold(Time::MAX, Time::min)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const ONE_WAY: Duration = Duration::from_millis(40);

    fn tags(all: &[u8]) -> Vec<RelayTag> {
        all.iter().map(|i| RelayTag([*i; 3])).collect()
    }

    struct Test {
        now: Time,
        routes: Routes,
        /// Relays that drop everything. Zero stands for the direct way.
        broken: Vec<u8>,
        answers: VecDeque<(Time, u64)>,
        sent: usize,
        in_use: bool,
    }

    impl Test {
        fn new(routes: &[&[u8]]) -> Self {
            let mut t = Self {
                now: Duration::from_secs(100),
                routes: Routes::default(),
                broken: Vec::new(),
                answers: VecDeque::new(),
                sent: 0,
                in_use: true,
            };
            t.set(routes);
            t
        }

        fn set(&mut self, routes: &[&[u8]]) {
            let all: Vec<_> = routes.iter().map(|r| tags(r)).collect();
            self.routes.set(&all, self.now);
        }

        fn run(&mut self, time: Duration) {
            let end = self.now + time;
            while self.now < end {
                self.now += 10 * MS;
                if self.in_use {
                    self.routes.on_used(self.now);
                }
                while let Some((_, nonce)) = self.answers.pop_front_if(|(at, _)| *at <= self.now) {
                    self.routes.on_answer(nonce, self.now);
                }
                for (nonce, between) in self.routes.on_timers(self.now) {
                    self.sent += 1;
                    let is_broken = |b: &u8| match between.is_empty() {
                        true => *b == 0,
                        false => between.contains(&RelayTag([*b; 3])),
                    };
                    if !self.broken.iter().any(is_broken) {
                        self.answers.push_back((self.now + 2 * ONE_WAY, nonce));
                    }
                }
            }
        }

        fn current(&self) -> &[RelayTag] {
            self.routes.current().unwrap()
        }
    }

    #[test]
    fn a_failure_is_noticed_within_a_second() {
        let mut t = Test::new(&[&[], &[1, 2]]);
        assert!(!t.routes.is_up());
        t.run(20 * 100 * MS);
        assert!(t.routes.is_up() && t.current().is_empty());
        assert_eq!(t.routes.round_trip_time(), Some(2 * ONE_WAY));
        for offset in 0..20 {
            t.run(15_000 * MS + offset * 10 * MS);
            assert!(t.current().is_empty());
            t.broken = vec![0];
            t.run(950 * MS);
            assert_eq!((t.current(), t.routes.is_up()), (&tags(&[1, 2])[..], true));
            // It is not used again at once.
            t.broken.clear();
            t.run(9_000 * MS);
            assert_eq!(t.current(), tags(&[1, 2]));
        }
        t.broken = vec![0, 1];
        t.run(2_000 * MS);
        assert!(!t.routes.is_up());
        t.broken = vec![0];
        t.run(1_000 * MS);
        assert_eq!((t.current(), t.routes.is_up()), (&tags(&[1, 2])[..], true));
    }

    #[test]
    fn routes_that_nobody_uses_cost_little() {
        let mut t = Test::new(&[&[], &[1]]);
        t.in_use = false;
        t.run(60_000 * MS);
        assert!((22..30).contains(&t.sent), "{}", t.sent);
        // They still are watched, and more closely once there is a packet.
        t.broken = vec![0];
        t.run(8_000 * MS);
        assert_eq!(t.current(), tags(&[1]));
        t.broken = vec![1];
        t.in_use = true;
        t.run(1_000 * MS);
        assert!(!t.routes.is_up() || t.current().is_empty());
    }

    #[test]
    fn a_new_plan_does_not_interrupt_anything() {
        let mut t = Test::new(&[&[], &[1]]);
        t.run(2_000 * MS);
        // The current route remains until the new one is known to work.
        t.set(&[&[2], &[]]);
        assert!(t.routes.is_up() && t.current().is_empty());
        t.run(9_000 * MS);
        assert!(t.current().is_empty());
        t.run(2_000 * MS);
        assert_eq!(t.current(), tags(&[2]));
        t.broken = vec![3];
        t.set(&[&[3], &[2]]);
        t.run(20_000 * MS);
        assert_eq!(t.current(), tags(&[2]));
        t.routes.on_lost(|between| between == tags(&[2]), t.now);
        assert!(!t.routes.is_up());
        // None of the old ones is left.
        t.broken.clear();
        t.set(&[&[4]]);
        t.run(200 * MS);
        assert_eq!((t.current(), t.routes.is_up()), (&tags(&[4])[..], true));
        t.set(&[]);
        assert_eq!((t.routes.current(), t.routes.is_up()), (None, false));
        assert_eq!(t.routes.next_wakeup(), Time::MAX);
    }

    #[test]
    fn some_loss_is_no_failure() {
        let mut t = Test::new(&[&[], &[1]]);
        t.run(2_000 * MS);
        for i in 0..400 {
            t.broken = if i % 4 < 2 { vec![0] } else { vec![] };
            t.run(200 * MS);
            assert!(t.current().is_empty(), "{i}");
        }
    }
}
