//! Datagrams of several flows in one connection, like those of a virtual network.

use std::collections::VecDeque;

use super::multipath::{App, Line, NOW, World, line, ways};
use super::policy::{policy, rules};
use super::*;

/// Something like TCP, which slows down when something is lost.
struct Sender {
    flow: u64,
    window: f64,
    /// The peer does not allow more.
    largest: f64,
    sent: u64,
    /// Up to there everything has arrived or is lost.
    known: u64,
    /// After this number a loss counts again.
    recovered: u64,
    /// Nothing was lost yet.
    is_starting: bool,
    /// What the peer has got, and when this side learns it.
    acks: VecDeque<(Time, u64)>,
    arrived: u64,
    /// How long each took.
    delays: Vec<Duration>,
}

impl Sender {
    fn new(flow: u64) -> Self {
        let (sent, known, recovered, arrived) = (0, 0, 0, 0);
        let (acks, delays) = (VecDeque::new(), Vec::new());
        Self {
            flow,
            window: 10.0,
            largest: f64::INFINITY,
            sent,
            known,
            recovered,
            is_starting: true,
            acks,
            arrived,
            delays,
        }
    }

    fn send(&mut self, w: &mut World) {
        while self.acks.front().is_some_and(|(at, _)| *at <= w.now) {
            let (_, number) = self.acks.pop_front().unwrap();
            if number < self.known {
                continue;
            }
            let is_lost = number > self.known;
            self.known = number + 1;
            if is_lost && number >= self.recovered {
                self.window = (self.window * 0.7).max(2.0);
                (self.recovered, self.is_starting) = (self.sent, false);
            } else {
                self.window += if self.is_starting { 1.0 } else { 1.0 / self.window };
            }
        }
        self.window = self.window.min(self.largest);
        let count = (self.known + self.window as u64).saturating_sub(self.sent);
        let packets = (0..count).map(|i| (self.flow, packet(self.flow, self.sent + i, w.now)));
        w.flows[0].ends[0].send_datagrams(packets.collect::<Vec<_>>(), w.now).unwrap();
        self.sent += count;
    }
}

/// The largest one, with the number of its flow, its own, and the time.
fn packet(flow: u64, number: u64, now: Time) -> Vec<u8> {
    let mut out = vec![0; MAX_DATAGRAM];
    for (o, n) in out.chunks_mut(8).zip([flow, number, now.as_micros() as u64]) {
        o.copy_from_slice(&n.to_le_bytes());
    }
    out
}

/// Flow 0 sends one datagram every 20 ms, and others as much as they can. Returns how long
/// the ones of flow 0 took in the end, sorted.
fn run(w: &mut World, senders: &mut [Sender], back: Duration, seconds: u32) -> Vec<Duration> {
    let mut small = Vec::new();
    for i in 0..seconds * 1000 {
        w.run(i * MS);
        if i % 20 == 0 {
            let data = packet(0, 0, w.now)[..100].to_vec();
            w.flows[0].ends[0].send_datagrams([(0, data)], w.now).unwrap();
        }
        senders.iter_mut().for_each(|s| s.send(w));
        while let Ok(all) = w.flows[0].ends[1].recv_datagrams(W) {
            for d in all {
                let n = |i: usize| u64::from_le_bytes(d[i * 8..][..8].try_into().unwrap());
                let took = w.now - Duration::from_micros(n(2));
                let is_late = i > seconds * 500;
                let Some(s) = senders.iter_mut().find(|s| s.flow == n(0)) else {
                    small.extend(is_late.then_some(took));
                    continue;
                };
                s.acks.push_back((w.now + back, n(1)));
                s.arrived += u64::from(is_late);
                s.delays.extend(is_late.then_some(took));
            }
        }
        if let Some(id) = w.flows[0].background {
            let [a, b] = &mut w.flows[0].ends;
            while a.write(id, &[0; 10_000], W).is_ok() {}
            while let Ok(1..) = b.read(id, &mut [0; 10_000], W) {}
        }
        w.timers[0] = [Some(w.now); 2];
    }
    small.sort();
    small
}

fn world(lines: &[Line], trips: &[u64]) -> World {
    let mut w = World::new(lines, 1);
    w.add(&ways(trips), App::Datagrams(1, 1000 * SECOND), Settings::default(), 1000 * SECOND);
    w.run(NOW);
    w
}

fn percentile(sorted: &[Duration], share: usize) -> Duration {
    sorted[(sorted.len() - 1) * share / 100]
}

/// Much data makes neither small amounts wait nor itself.
#[test]
fn flows_do_not_wait_for_each_other() {
    for (mbit, trip) in [(5.0, 20), (20.0, 40), (100.0, 20)] {
        let mut w = world(&[line(mbit, 100 * MS)], &[trip]);
        let mut senders = [Sender::new(1), Sender::new(2)];
        let small = run(&mut w, &mut senders, trip as u32 * MS / 2, 20);
        let half = trip as u32 * MS / 2;
        let extra = [50, 99].map(|p| percentile(&small, p) - half);
        let mb = |s: &Sender| (s.arrived * MAX_DATAGRAM as u64 * 8) as f64 / 10e6;
        let rates = [mb(&senders[0]), mb(&senders[1])];
        let own = senders.iter_mut().map(|s| {
            s.delays.sort();
            percentile(&s.delays, 50) - half
        });
        let own = own.max().unwrap();
        println!("{mbit}: {extra:?} {rates:.1?} {own:?}");
        assert!(small.len() > 480, "{}", small.len());
        assert!(extra[0] < 15 * MS && extra[1] < 20 * MS, "{mbit}: {extra:?}");
        assert!(rates[0] + rates[1] > 0.75 * mbit, "{mbit}: {rates:?}");
        assert!(rates[0] / rates[1] > 0.5 && rates[1] / rates[0] > 0.5, "{rates:?}");
        assert!(own < 60 * MS, "{mbit}: {own:?}");
    }
}

/// Neither gets everything, although both are large.
#[test]
fn streams_and_datagrams_take_turns() {
    let mut w = world(&[line(20.0, 100 * MS)], &[20]);
    w.add_background(0);
    let mut senders = [Sender::new(1)];
    let small = run(&mut w, &mut senders, 10 * MS, 10);
    let mbit = (senders[0].arrived * MAX_DATAGRAM as u64 * 8) as f64 / 5e6;
    assert!(mbit > 5.0 && mbit < 15.0, "{mbit}");
    assert!(percentile(&small, 99) < 35 * MS, "{:?}", percentile(&small, 99));
}

/// Only the large flow takes the path for large amounts.
#[test]
fn every_flow_has_its_own_class() {
    let p = policy()
        .traffic("interactive", [Tier::fastest(["a"])])
        .traffic("bulk", [Tier::fastest(["b"])]);
    let mut w = world(&[line(20.0, 100 * MS); 2], &[20, 20]);
    w.flows[0].ends[0].set_policy(rules(&p), w.now);
    w.from = START + SECOND;
    let small = run(&mut w, &mut [Sender::new(1)], 10 * MS, 5);
    // 40 kbit/s, and some acknowledgements.
    let used = &w.flows[0].used;
    assert!(used[0] < 100_000 && used[1] > 5_000_000, "{used:?}");
    assert!(percentile(&small, 99) < 15 * MS, "{small:?}");
    // The application can choose the class for all of them.
    w.flows[0].ends[0].set_class(None, "interactive");
    w.flows[0].used.fill(0);
    w.flows[0].ends[0].send_datagrams([(1, vec![0; 1000]), (9, vec![0; 1000])], w.now).unwrap();
    w.timers[0][0] = Some(w.now);
    w.run(6 * SECOND);
    assert!(w.flows[0].used[0] > 2000, "{:?}", w.flows[0].used);
}

#[test]
fn queues_are_limited() {
    let mut w = world(&[line(100.0, 100 * MS)], &[2]);
    let mut count = |datagrams: Vec<(u64, Vec<u8>)>| {
        let [a, b] = &mut w.flows[0].ends;
        a.send_datagrams(datagrams, w.now).unwrap();
        while b.recv_datagrams(W).is_ok() {}
        w.timers[0][0] = Some(w.now);
        let (mut all, until) = (Vec::new(), w.now + SECOND);
        while w.now < until {
            w.run(w.now - START + MS);
            while let Ok(d) = w.flows[0].ends[1].recv_datagrams(W) {
                all.extend(d.into_iter().map(|d| u64::from_le_bytes(d[..8].try_into().unwrap())));
            }
        }
        all.sort();
        all
    };
    // New flows may push out others, but only if there are too many.
    let one = |flow: u64| (flow, flow.to_le_bytes().to_vec());
    assert!(count((0..4000).map(one).collect()).into_iter().eq(0..4000));
    assert_eq!(count((0..9000).map(one).collect()).len(), 4096);
    // The one that has many loses some.
    let many = (0..5000).map(|n| (1, one(n).1)).chain((5000..5100).map(one));
    let all = count(many.collect());
    assert!((5000..5100).all(|n| all.contains(&n)) && all.contains(&4999) && !all.contains(&0));
}

/// The path is full, although there is never more to send than it may take.
#[test]
fn limited_senders_do_not_fill_the_path() {
    for share in [0.8, 1.2, 1.5, 2.0] {
        let mut w = world(&[line(100.0, 60 * MS)], &[40]);
        let mut senders = [Sender::new(1)];
        // Of what is on its way if nothing waits.
        senders[0].largest = share * 100e6 / 8.0 * 0.04 / MAX_DATAGRAM as f64;
        let small = run(&mut w, &mut senders, 20 * MS, 20);
        let extra = [50, 99].map(|p| percentile(&small, p) - 20 * MS);
        let mbit = (senders[0].arrived * MAX_DATAGRAM as u64 * 8) as f64 / 10e6;
        assert!(extra[0] < 8 * MS && extra[1] < 20 * MS, "{share}: {extra:?}");
        assert!(mbit > 90.0 * share.min(1.0), "{share}: {mbit}");
    }
}
