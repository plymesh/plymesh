//! Several connections that share one link, to see how fast they are and how they treat
//! each other.

use super::*;
use Congestion::{Bbr, Cubic};

/// What the data goes through. Acknowledgements only meet the delay and the loss.
#[derive(Clone, Copy)]
struct Way {
    /// Bytes per second.
    rate: f64,
    /// Bytes that may wait for being sent.
    queue: f64,
    round_trip: Duration,
    /// Share of the packets that get lost for no reason, in both directions.
    loss: f64,
    /// How many get lost one after the other.
    burst: f64,
    /// Drops what exceeds this rate instead of letting it wait, with this many bytes of
    /// tolerance.
    policer: Option<(f64, f64)>,
}

impl Way {
    fn new(mbit: f64, round_trip: Duration, queue: f64) -> Self {
        let rate = mbit * 1e6 / 8.0;
        let queue = queue * rate * round_trip.as_secs_f64();
        Self { rate, queue, round_trip, loss: 0.0, burst: 1.0, policer: None }
    }

    fn lossy(self, loss: f64) -> Self {
        Self { loss, ..self }
    }
}

struct Flow {
    ends: [Connection; 2],
    id: u64,
    start: Time,
    /// Bytes that arrived in the measured time.
    read: u64,
    sent: u64,
    dropped: u64,
    /// When the last packet of a burst of losses was lost, for each direction.
    unlucky: [Option<Time>; 2],
}

#[derive(Debug)]
struct Outcome {
    /// Megabits per second.
    rates: Vec<f64>,
    /// Share of the packets that did not fit into the queue or the policer.
    dropped: Vec<f64>,
    /// Average time in the queue.
    waiting: Duration,
}

/// Runs one bulk transfer for each entry, which starts after the given time, and measures
/// what arrives between `from` and `to`.
fn run(way: Way, flows: &[(Congestion, Duration)], from: Duration, to: Duration) -> Outcome {
    run_seed(way, flows, from, to, 1)
}

fn run_seed(
    way: Way,
    flows: &[(Congestion, Duration)],
    from: Duration,
    to: Duration,
    seed: u64,
) -> Outcome {
    let mut flows: Vec<_> = flows
        .iter()
        .map(|&(congestion, start)| {
            let settings = Settings { congestion, ..Settings::default() };
            let mut ends = pair_with([settings; 2]);
            let id = ends[0].open(W).unwrap();
            let start = START + start;
            Flow { ends, id, start, read: 0, sent: 0, dropped: 0, unlucky: [None; 2] }
        })
        .collect();
    let (from, to) = (START + from, START + to);
    let mut rng = Rng(seed);
    let mut lost = |unlucky: &mut Option<Time>, now: Time| {
        let chance = match *unlucky {
            _ if way.burst == 1.0 => way.loss,
            Some(at) if now < at + 10 * MS => 1.0 - 1.0 / way.burst,
            _ => way.loss / way.burst / (1.0 - way.loss),
        };
        let lost = (rng.below(1 << 32) as f64) < chance * (1_u64 << 32) as f64;
        *unlucky = lost.then_some(now);
        lost
    };
    // Arrival, order, flow, receiver, packet.
    let mut on_way = BinaryHeap::<Reverse<(Time, u64, usize, usize, Vec<u8>)>>::new();
    let (mut now, mut order, mut busy_until) = (START, 0, START);
    let mut tokens = way.policer.map_or(0.0, |(_, burst)| burst);
    let mut refilled = START;
    let (mut waited, mut packets) = (Duration::ZERO, 0);
    let mut timers = vec![[Some(START); 2]; flows.len()];
    let zeros = vec![0; 64 * 1024];
    let mut buf = vec![0; 256 * 1024];
    while now < to {
        for (i, f) in flows.iter_mut().enumerate() {
            for end in 0..2 {
                if timers[i][end].is_none_or(|at| at > now) || now < f.start {
                    continue;
                }
                if end == 0 {
                    while f.ends[0].write(f.id, &zeros, W).is_ok() {}
                } else {
                    while let Ok(n @ 1..) = f.ends[1].read(f.id, &mut buf, W) {
                        f.read += if now >= from { n as u64 } else { 0 };
                    }
                }
                while let Some((_, p)) = f.ends[end].poll(now, &|_| true) {
                    let mut at = now;
                    if end == 0 {
                        busy_until = busy_until.max(now);
                        let wait = busy_until - now;
                        let mut fits = wait.as_secs_f64() * way.rate <= way.queue;
                        if let Some((rate, burst)) = way.policer {
                            let new = (now - refilled).as_secs_f64() * rate;
                            (tokens, refilled) = ((tokens + new).min(burst), now);
                            fits &= tokens >= p.len() as f64;
                            tokens -= if fits { p.len() as f64 } else { 0.0 };
                        }
                        if now >= from {
                            f.sent += 1;
                            f.dropped += u64::from(!fits);
                        }
                        if !fits {
                            continue;
                        }
                        busy_until += Duration::from_secs_f64(p.len() as f64 / way.rate);
                        at = busy_until;
                        if now >= from {
                            (waited, packets) = (waited + wait, packets + 1);
                        }
                    }
                    if lost(&mut f.unlucky[end], at) {
                        continue;
                    }
                    order += 1;
                    on_way.push(Reverse((at + way.round_trip / 2, order, i, 1 - end, p)));
                }
                let next = f.ends[end].next_wakeup(now).map(|at| at.max(now + MS / 100));
                timers[i][end] = next;
            }
        }
        let arrival = on_way.peek().map(|Reverse(e)| e.0);
        let timer = timers.iter().zip(&flows);
        let timer = timer.flat_map(|(t, f)| t.iter().flatten().map(|t| (*t).max(f.start))).min();
        now = arrival.into_iter().chain(timer).min().unwrap();
        while let Some(Reverse((at, ..))) = on_way.peek()
            && *at <= now
        {
            let Reverse((_, _, i, to, packet)) = on_way.pop().unwrap();
            flows[i].ends[to].receive(remote(), &packet, now);
            timers[i][to] = Some(now);
        }
    }
    let time = (to - from).as_secs_f64();
    Outcome {
        rates: flows.iter().map(|f| f.read as f64 * 8.0 / 1e6 / time).collect(),
        dropped: flows.iter().map(|f| f.dropped as f64 / f.sent.max(1) as f64).collect(),
        waiting: waited / packets.max(1),
    }
}

/// Prints what each algorithm achieves in many situations.
#[test]
#[ignore = "for comparing by hand"]
fn table() {
    const NOW: Duration = Duration::ZERO;
    let show = |name: &str, o: Outcome| {
        let rates: Vec<_> = o.rates.iter().map(|r| format!("{r:6.2}")).collect();
        let dropped: Vec<_> = o.dropped.iter().map(|r| format!("{:4.1}%", r * 100.0)).collect();
        println!("{name:44} {} | {} | {:?}", rates.join(" "), dropped.join(" "), o.waiting);
    };
    let alone = [
        ("100 Mbit 40 ms 1 %", Way::new(100.0, 40 * MS, 1.0).lossy(0.01)),
        ("20 Mbit 240 ms 6.5 %", Way::new(20.0, 240 * MS, 1.0).lossy(0.065)),
        (
            "20 Mbit 240 ms 6.5 % bursts of 4",
            Way { burst: 4.0, ..Way::new(20.0, 240 * MS, 1.0).lossy(0.065) },
        ),
        ("20 Mbit 240 ms 12 %", Way::new(20.0, 240 * MS, 1.0).lossy(0.12)),
        ("100 Mbit 20 ms", Way::new(100.0, 20 * MS, 1.0)),
        ("100 Mbit 100 ms", Way::new(100.0, 100 * MS, 1.0)),
        ("100 Mbit 40 ms queue 0.1", Way::new(100.0, 40 * MS, 0.1)),
        ("100 Mbit 40 ms queue 4", Way::new(100.0, 40 * MS, 4.0)),
        (
            "policer 4 Mbit 40 ms",
            Way { policer: Some((500_000.0, 50_000.0)), ..Way::new(100.0, 40 * MS, 1.0) },
        ),
        (
            "policer 4 Mbit 160 ms",
            Way { policer: Some((500_000.0, 50_000.0)), ..Way::new(100.0, 160 * MS, 1.0) },
        ),
    ];
    std::thread::scope(|s| {
        for (name, way) in alone {
            for c in [Bbr, Cubic] {
                let show = &show;
                s.spawn(move || {
                    show(&format!("{name} {c:?} 0-10 s"), run(way, &[(c, NOW)], NOW, 10 * SECOND));
                    let o = run(way, &[(c, NOW)], 10 * SECOND, 40 * SECOND);
                    show(&format!("{name} {c:?} 10-40 s"), o);
                });
            }
        }
        for (mbit, rtt) in [(20.0, 40), (100.0, 40), (20.0, 200)] {
            for queue in [0.25, 1.0, 4.0] {
                let way = Way::new(mbit, rtt * MS, queue);
                for flows in [
                    vec![(Bbr, NOW), (Cubic, NOW)],
                    vec![(Cubic, NOW), (Bbr, 5 * SECOND)],
                    vec![(Bbr, NOW), (Cubic, 5 * SECOND)],
                    vec![(Bbr, NOW), (Bbr, 5 * SECOND)],
                    vec![(Cubic, NOW), (Cubic, 5 * SECOND)],
                ] {
                    let show = &show;
                    s.spawn(move || {
                        let names: Vec<_> =
                            flows.iter().map(|(c, at)| format!("{c:?}@{}", at.as_secs())).collect();
                        let name = format!("{mbit} Mbit {rtt} ms q{queue} {}", names.join(" "));
                        show(&name, run(way, &flows, 20 * SECOND, 80 * SECOND));
                    });
                }
            }
        }
    });
}

const FROM_START: Duration = Duration::ZERO;

fn alone(way: Way, from: Duration, to: Duration) -> (f64, f64) {
    let o = run(way, &[(Bbr, FROM_START)], from, to);
    (o.rates[0], o.dropped[0])
}

#[test]
fn unavoidable_loss_costs_little() {
    let (rate, _) = alone(Way::new(100.0, 40 * MS, 1.0).lossy(0.01), 2 * SECOND, 10 * SECOND);
    assert!(rate > 80.0, "{rate}");
}

#[test]
fn much_unavoidable_loss_costs_little() {
    let way = Way::new(20.0, 240 * MS, 1.0).lossy(0.065);
    let (rate, _) = alone(way, 10 * SECOND, 40 * SECOND);
    assert!(rate > 14.0, "{rate}");
    let (rate, _) = alone(Way { burst: 4.0, ..way }, 10 * SECOND, 40 * SECOND);
    assert!(rate > 13.0, "in bursts: {rate}");
}

#[test]
fn a_path_without_loss_is_used_fully() {
    for (round_trip, least) in [(20, 92.0), (100, 82.4)] {
        let (rate, dropped) = alone(Way::new(100.0, round_trip * MS, 1.0), FROM_START, 10 * SECOND);
        assert!(rate > least, "{round_trip} ms: {rate}");
        assert!(dropped < 0.01, "{round_trip} ms: {dropped}");
    }
}

/// Sending more than such a path takes only makes it drop more.
#[test]
fn a_limited_rate_is_respected() {
    for round_trip in [40, 160] {
        let policer = Some((500_000.0, 50_000.0));
        let way = Way { policer, ..Way::new(100.0, round_trip * MS, 1.0) };
        let (rate, dropped) = alone(way, 10 * SECOND, 40 * SECOND);
        assert!(rate > 3.2, "{round_trip} ms: {rate}");
        assert!(dropped < 0.05, "{round_trip} ms: {dropped}");
    }
}

/// Queues belong to everybody, and waiting in them helps nobody.
#[test]
fn queues_stay_short() {
    let way = Way::new(20.0, 40 * MS, 4.0);
    let o = run(way, &[(Bbr, FROM_START)], 5 * SECOND, 20 * SECOND);
    assert!(o.waiting < 10 * MS && o.rates[0] > 18.0, "{o:?}");
    let o = run(way, &[(Cubic, FROM_START)], 5 * SECOND, 20 * SECOND);
    assert!(o.waiting > 80 * MS, "{o:?}");
}

fn check_shares(queue: f64) {
    let check = |flows: [(Congestion, Duration); 2]| {
        let o = run(Way::new(10.0, 40 * MS, queue), &flows, 15 * SECOND, 45 * SECOND);
        assert!(o.rates.iter().all(|r| *r > 2.5), "{flows:?}: {o:?}");
    };
    check([(Bbr, FROM_START), (Cubic, FROM_START)]);
    check([(Bbr, FROM_START), (Cubic, 5 * SECOND)]);
    check([(Cubic, FROM_START), (Bbr, 5 * SECOND)]);
    check([(Bbr, FROM_START), (Bbr, 5 * SECOND)]);
}

#[test]
fn others_get_their_share_of_a_short_queue() {
    check_shares(0.25);
}

#[test]
fn others_get_their_share_of_a_queue() {
    check_shares(1.0);
}

#[test]
fn others_get_their_share_of_a_long_queue() {
    check_shares(4.0);
}

/// Losing many of the first packets by chance must not have consequences for long.
#[test]
fn bad_luck_at_the_start_is_forgotten() {
    let way = Way::new(20.0, 235 * MS, 0.5).lossy(0.14);
    for seed in 1..=12 {
        let way = Way { burst: if seed % 2 == 0 { 3.0 } else { 1.0 }, ..way };
        let o = run_seed(way, &[(Bbr, FROM_START)], 10 * SECOND, 20 * SECOND, seed);
        assert!(o.rates[0] > 9.0, "{seed}: {o:?}");
    }
}
