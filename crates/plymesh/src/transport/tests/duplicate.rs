//! Small amounts of data are sent on two paths, large ones are not.

use super::multipath::*;
use super::policy::*;
use super::*;
use crate::policy::{Line as PolicyLine, Policy, Tier};

const ALWAYS: Duration = Duration::from_secs(1000);

/// Two paths over links of their own, and one of them may be a relay.
pub(super) fn two(lines: [Line; 2], trips: [u64; 2], relay: bool, app: App, seed: u64) -> World {
    let mut w = World::new(&lines, seed);
    let remotes = [address(0), if relay { relayed_by(7) } else { address(1) }];
    w.add_at(&remotes, &ways(&trips), app, Settings::default(), 2 * SECOND);
    w
}

/// The one below which this share of the values is.
fn quantile(values: &[Duration], share: f64) -> Duration {
    let mut v = values.to_vec();
    v.sort();
    v[((v.len() - 1) as f64 * share) as usize]
}

/// Everything arrives as if only the slower path existed, and nothing gets lost.
#[test]
fn a_failing_path_causes_no_pause() {
    for_all(16, |seed| {
        // Much of what is large is on its way before the failure is noticed.
        let size = if seed & 12 == 12 { 1100 } else { 200 };
        let app = match seed & 1 {
            0 => App::Datagrams(size, 10 * MS),
            _ => App::Messages(size as u64, 10 * MS),
        };
        let mut lines = [line(20.0, 50 * MS); 2];
        lines[seed as usize >> 1 & 1].down = Some((4 * SECOND, ALWAYS));
        let trips = [[20, 50], [30, 30], [20, 50], [200, 210]][seed as usize >> 2 & 3];
        let mut w = two(lines, trips, seed & 8 != 0, app, seed);
        // At first, long paths do not take as much as that.
        w.from = START + 3 * SECOND;
        w.run(10 * SECOND);
        let f = &w.flows[0];
        let longest = *f.latencies.iter().max().unwrap();
        let limit = trips[1] as u32 * MS / 2 + 20 * MS;
        let on_way = trips[1] / 20 + 2;
        println!("{seed}: {longest:?}");
        assert!(longest < limit, "{seed}: {longest:?}");
        // The last ones are still on their way.
        let unit = if seed & 1 == 0 { 1 } else { size as u64 };
        assert!(f.written - f.read <= on_way * unit, "{seed}: {} {}", f.written, f.read);
    });
}

#[test]
fn few_datagrams_get_lost() {
    for_all(4, |seed| {
        let lossy = Line { loss: 0.05, ..line(20.0, 50 * MS) };
        let mut w = two([lossy; 2], [20, 40], seed & 1 == 1, App::Datagrams(200, 5 * MS), seed);
        w.run(102 * SECOND);
        let f = &w.flows[0];
        let lost = 1.0 - f.read as f64 / f.written as f64;
        println!("{seed}: {:.2} %", lost * 100.0);
        assert!(lost < 0.004, "{seed}: {lost}");
    });
}

/// A file and something small at the same time.
#[test]
fn small_amounts_do_not_wait_for_large_ones() {
    for_all(12, |seed| {
        let app = match seed & 1 {
            0 => App::Datagrams(200, 20 * MS),
            _ => App::Messages(200, 20 * MS),
        };
        let trips = [[20, 30], [40, 60], [20, 100]][seed as usize % 3];
        let run = |background: bool| {
            let mut w = two([line(20.0, 100 * MS); 2], trips, seed & 2 != 0, app, seed);
            if background {
                w.add_background(0);
            }
            w.from = START + 4 * SECOND;
            w.run(20 * SECOND);
            let sent = w.flows[0].used[0] as f64 * 8e-6 / 16.0;
            (quantile(&w.flows[0].latencies, 0.99), sent)
        };
        let ((alone, _), (together, sent)) = (run(false), run(true));
        println!("{seed}: {trips:?} {alone:?} {together:?} {sent}");
        assert!(together <= 2 * alone, "{seed}: {alone:?} {together:?}");
        // Without making the large one slower.
        assert!(sent > 19.0, "{seed}: {sent}");
    });
}

/// Megabits per second on each path while the application sends at this rate.
fn sent(paths: usize, mbit: f64, policy: &Policy) -> Vec<f64> {
    let mut w = world(paths, App::Messages((mbit * 1250.0) as u64, 10 * MS), policy);
    used(&mut w, 3 * SECOND, 13 * SECOND)
}

#[test]
fn nothing_is_added_with_one_path() {
    let once = Policy::new().tiers([Tier::fastest(["all"])]);
    for mbit in [0.2, 1.5, 5.0] {
        assert_eq!(sent(1, mbit, &Policy::new()), sent(1, mbit, &once), "{mbit}");
    }
}

#[test]
fn only_so_much_is_sent_twice() {
    let sum = |v: Vec<f64>| v.into_iter().sum::<f64>();
    let once = Policy::new().tiers([Tier::fastest(["all"])]);
    let twice = |max| Policy::new().tiers([Tier::duplicate(["all"]).max_extra_mbit(max)]);
    let extra = |mbit, p: &Policy| sum(sent(3, mbit, p)) - sum(sent(3, mbit, &once));
    // A small amount completely, and a large one not at all.
    let small = extra(1.5, &twice(2.0));
    assert!((1.4..1.8).contains(&small), "{small}");
    // Repairs are as large as the largest packet they are for.
    let small = extra(1.5, &Policy::new());
    assert!((1.4..2.0).contains(&small), "{small}");
    let large = extra(5.0, &Policy::new());
    assert!(large < 0.1, "{large}");
    for max in [0.5, 2.0] {
        let e = extra(5.0, &twice(max));
        assert!((0.8 * max..1.15 * max).contains(&e), "{max}: {e}");
    }
    let e = extra(5.0, &twice(20.0));
    assert!((4.8..5.8).contains(&e), "{e}");
}

/// If the allowance is not enough for all, a stream with little data still arrives in time.
#[test]
fn streams_with_little_data_are_sent_twice_first() {
    let p = policy().tiers([Tier::duplicate(["a", "b"]).max_extra_mbit(0.5)]);
    let mut lines = [line(20.0, 50 * MS); 2];
    lines[0].down = Some((8 * SECOND, ALWAYS));
    let mut w = two(lines, [20, 30], false, App::Messages(100, 20 * MS), 1);
    let busy = w.flows[0].ends[0].open(W).unwrap();
    w.flows[0].ends[0].set_policy(rules(&p), START);
    for i in 0..1000 {
        w.run(2 * SECOND + i * 10 * MS);
        // 4 Mbit/s.
        w.flows[0].ends[0].write(busy, &[0; 5000], W).unwrap();
        w.flows[0].ends[1].read(busy, &mut [0; 100_000], W).ok();
        w.timers[0] = [Some(w.now); 2];
    }
    let longest = *w.flows[0].latencies.iter().max().unwrap();
    assert!(longest < 40 * MS, "{longest:?}");
}

/// The class changes, but not all the time.
#[test]
fn a_changing_rate_does_not_change_the_class_all_the_time() {
    let count = |high: f64, low: f64, every: u32| {
        let rates = (0..200).map(|i| (i * every, if i % 2 == 0 { high } else { low }));
        let mut w = world(2, steady(rates), &Policy::new());
        let (mut changes, mut last) = (0, true);
        for i in 0..600 {
            w.run(SECOND + i * 100 * MS);
            let t = w.flows[0].ends[0].traffic(w.now);
            assert_eq!((&*t[0].class, &*t[1].class), ("interactive", "bulk"));
            let is_small = if t[0].mbit == t[1].mbit { last } else { t[0].mbit > t[1].mbit };
            changes += u32::from(is_small != last);
            last = is_small;
        }
        changes
    };
    assert_eq!(count(1.2, 1.2, 1), 0);
    // Once, although it is low now and then.
    assert_eq!(count(2.5, 1.6, 1), 1);
    assert_eq!(count(2.5, 0.2, 2), 1);
}

/// After it was large for some time.
#[test]
fn a_small_amount_is_sent_twice_again() {
    let mut w = world(2, steady([(0, 6.0), (4, 0.5)]), &Policy::new());
    let u = used(&mut w, 2 * SECOND, 4 * SECOND);
    assert!(u[0] > 6.0 && u[1] < 0.1, "{u:?}");
    let u = used(&mut w, 6 * SECOND, 7 * SECOND);
    assert!(u[0] > 0.5 && u[1] < 0.1, "{u:?}");
    let u = used(&mut w, 8 * SECOND, 10 * SECOND);
    assert!(u[0] > 0.5 && u[1] > 0.5, "{u:?}");
}

#[test]
fn datagrams_have_a_class_too() {
    let p = policy().traffic("x", [Tier::fastest(["c"])]);
    // 1 Mbit/s, and much more.
    for (size, expected) in [(625, [true, true, false]), (1100, [true, false, false])] {
        let every = if size == 625 { 5 * MS } else { 2 * MS };
        let mut w = world(3, App::Datagrams(size, every), &p);
        let u = used(&mut w, 3 * SECOND, 5 * SECOND);
        assert_eq!([0, 1, 2].map(|i| u[i] > 0.9), expected, "{size}: {u:?}");
        w.flows[0].ends[0].set_class(None, "x");
        let u = used(&mut w, 5 * SECOND, 7 * SECOND);
        assert_eq!([0, 1, 2].map(|i| u[i] > 0.9), [false, false, true], "{size}: {u:?}");
        assert!(w.flows[0].written - w.flows[0].read < 20);
    }
}

/// Some paths are used by one class only, and the application can choose another one.
#[test]
fn every_class_has_its_own_paths() {
    let p = policy()
        .traffic("interactive", [Tier::duplicate(["a", "b"])])
        .traffic("bulk", [Tier::fastest(["b"])])
        .traffic("backup", [Tier::fastest(["c"]).or_wait()]);
    let mut w = world(3, App::Messages(1250, 10 * MS), &p);
    let u = used(&mut w, 3 * SECOND, 5 * SECOND);
    assert!(u[0] > 1.0 && u[1] > 1.0 && u[2] < 0.1, "{u:?}");
    w.add_background(0);
    let u = used(&mut w, 7 * SECOND, 9 * SECOND);
    assert!(u[0] > 1.0 && u[0] < 1.3 && u[1] > 9.0 && u[2] < 0.1, "{u:?}");
    let id = w.flows[0].background;
    w.flows[0].ends[0].set_class(id, "backup");
    let u = used(&mut w, 11 * SECOND, 13 * SECOND);
    assert!(u[0] < 1.3 && u[1] < 1.3 && u[2] > 9.0, "{u:?}");
    let mbit: Vec<_> =
        w.flows[0].ends[0].traffic(w.now).into_iter().map(|t| (t.class, t.mbit > 0.5)).collect();
    assert_eq!(
        mbit,
        [("interactive".into(), true), ("backup".into(), true), ("bulk".into(), false)]
    );
    // A name the policy does not know changes nothing.
    w.flows[0].ends[0].set_class(id, "unknown");
    let u = used(&mut w, 15 * SECOND, 17 * SECOND);
    assert!(u[1] > 9.0 && u[2] < 0.1, "{u:?}");
}

/// The best second path has the least in common with the first one.
#[test]
fn the_second_path_is_as_independent_as_possible() {
    let on = |socket, i| Remote::UdpFrom { socket, addr: ([10, 0, i, 1], 1).into() };
    let check = |policy: &Policy, remotes: &[Remote], expected: Protection, second: usize| {
        let mut w = World::new(&vec![line(20.0, 50 * MS); remotes.len()], 1);
        // Those that come later are faster, which does not matter.
        let trips: Vec<_> = (0..remotes.len() as u64).map(|i| 60 - 5 * i).collect();
        let app = App::Datagrams(200, 20 * MS);
        w.add_at(remotes, &ways(&trips), app, Settings::default(), 3 * SECOND);
        w.flows[0].ends[0].set_policy(rules(policy), START);
        let u = used(&mut w, 4 * SECOND, 6 * SECOND);
        let main = w.flows[0].ends[0].remote();
        let first = remotes.iter().position(|r| *r == main).unwrap();
        for (i, u) in u.iter().enumerate() {
            assert_eq!(*u > 0.05, i == first || i == second, "{i} {first} {second}");
        }
        let traffic = w.flows[0].ends[0].traffic(w.now).remove(0);
        assert_eq!(traffic.protection, Some(expected));
    };
    let any = Policy::new();
    let relay = || relayed_by(7);
    check(&any, &[on(1, 0), relay()], Protection::Relay, 1);
    check(&any, &[on(1, 0)], Protection::None, 0);
    check(&any, &[relayed_by(1), relayed_by(2)], Protection::Relay, 1);
    // Faster ones that share more are worse.
    check(&any, &[on(1, 0), relay(), on(1, 1)], Protection::Relay, 1);
    check(&any, &[on(1, 0), on(2, 1), on(1, 2)], Protection::Interface, 1);
    // The policy asks for one of each.
    let both = Policy::new().tiers([Tier::duplicate(["direct", "relay"])]);
    check(&both, &[on(1, 0), on(2, 1), relay()], Protection::Relay, 2);
    // Both have an interface of their own, and the relay is not needed.
    check(&any, &[on(1, 0), on(2, 1), relay()], Protection::Interface, 1);
}

/// Packets contain data of several streams, and the control frames for the other direction.
#[test]
fn everything_that_got_lost_is_repeated() {
    for_all(8, |seed| {
        let lossy = Line { loss: 0.2, ..line(20.0, 50 * MS) };
        let p = Policy::new().tiers([Tier::duplicate(["all"]).max_extra_mbit(1.0)]);
        let settings =
            Settings { connection_window: 100_000, stream_window: 30_000, ..Settings::default() };
        let mut w = World::new(&[lossy; 2], seed);
        w.add(&ways(&[20, 30]), App::Steady(&[(Duration::ZERO, 0.0)]), settings, SECOND);
        let ends = &mut w.flows[0].ends;
        ends.iter_mut().for_each(|e| e.set_policy(rules(&p), START));
        let size = 400_000;
        let ids = [0, 1].map(|end| [(); 4].map(|()| (end, ends[end].open(W).unwrap())));
        let mut all: Vec<_> =
            ids.into_iter().flatten().map(|(end, id)| Transfer::new(end, id, size)).collect();
        let mut time = 2 * SECOND;
        while all.iter_mut().filter_map(|t| (!t.step(&mut w.flows[0].ends)).then_some(())).count()
            > 0
        {
            w.timers[0] = [Some(w.now); 2];
            time += 5 * MS;
            w.run(time);
            assert!(
                time < 60 * SECOND,
                "{seed}: {:?}",
                all.iter().map(|t| t.read).collect::<Vec<_>>()
            );
        }
        println!("{seed}: {time:?}");
    });
}

/// But not if repeating it is faster.
#[test]
fn a_slow_copy_is_not_waited_for() {
    let lossy = Line { loss: 0.1, ..line(20.0, 50 * MS) };
    let lines = [lossy, line(20.0, 50 * MS)];
    let ways = [Tier::duplicate(["all"]), Tier::protect(["all"])];
    for p in ways.map(|t| Policy::new().tiers([t])) {
        let mut all = for_all(9, |seed| {
            let mut w = two(lines, [10, 200], false, App::Messages(1000, 10 * MS), seed);
            w.flows[0].ends[0].set_policy(rules(&p), START);
            w.run(20 * SECOND);
            let l = &w.flows[0].latencies;
            assert!(quantile(l, 0.5) < 10 * MS, "{seed}");
            quantile(l, 0.95)
        });
        // Sometimes the first path seems to have failed for a moment.
        all.sort();
        println!("{all:?}");
        assert!(all[4] < 30 * MS);
    }
}

/// The copy that has arrived is enough.
#[test]
fn what_got_lost_is_not_sent_again() {
    let lossy = Line { loss: 0.2, ..line(20.0, 50 * MS) };
    let lines = [lossy, line(20.0, 50 * MS)];
    let mut w = two(lines, [20, 60], false, App::Messages(1000, 10 * MS), 1);
    let u = used(&mut w, 3 * SECOND, 13 * SECOND);
    assert!(u[0] < 0.92 && u[1] < 0.92, "{u:?}");
}

#[test]
fn copies_respect_the_limit_of_a_line() {
    let mobile = PolicyLine::direct().peer_network([10, 0, 1, 0].into(), 24).max_mbit(0.4);
    let p = Policy::new().line("mobile", mobile).tiers([Tier::duplicate(["direct"])]);
    let mut w = world(2, App::Messages(1000, 10 * MS), &p);
    let u = used(&mut w, 3 * SECOND, 13 * SECOND);
    assert!(u[0] > 0.8 && (0.3..0.45).contains(&u[1]), "{u:?}");
}

#[test]
fn copies_wait_while_a_link_is_busy() {
    let mut w = two([line(20.0, 50 * MS); 2], [20, 30], false, App::Messages(9, SECOND), 1);
    w.run(4500 * MS);
    let (id, now) = (w.flows[0].id, w.now);
    let sender = &mut w.flows[0].ends[0];
    let mut count = |time, is_free: bool, message: &[u8]| {
        sender.write(id, message, W).unwrap();
        let on_second = |r: &Remote| *r == address(1);
        let mut packets = 0;
        while let Some((to, _)) = sender.poll(now + time, &|r| is_free || !on_second(r)) {
            packets += usize::from(on_second(&to));
        }
        packets
    };
    assert_eq!(count(MS, true, b"a"), 1);
    assert_eq!(count(2 * MS, false, b"b"), 0);
    assert_eq!(count(3 * MS, true, b""), 1);
    // New data takes whichever is free.
    sender.send_datagram(b"d").unwrap();
    let first = sender.poll(now + 4 * MS, &|r| *r == address(1));
    assert_eq!(first.map(|(to, _)| to), Some(address(1)));
}

/// Every message has a stream of its own.
#[test]
fn the_end_of_a_stream_is_sent_twice() {
    for down in [0, 1] {
        let mut lines = [line(20.0, 50 * MS); 2];
        // Not noticed before the stream ends.
        lines[down].down = Some((3102 * MS, ALWAYS));
        let mut w = two(lines, [20, 30], false, App::Messages(9, MS), 1);
        w.run(3100 * MS);
        let id = w.flows[0].ends[0].open(W).unwrap();
        let sender = &mut w.flows[0].ends[0];
        sender.write(id, b"x", W).unwrap();
        w.timers[0] = [Some(w.now); 2];
        w.run(3105 * MS);
        // Only a sign of the end is left.
        w.flows[0].ends[0].finish(id).unwrap();
        w.timers[0] = [Some(w.now); 2];
        w.run(3125 * MS);
        let receiver = &mut w.flows[0].ends[1];
        let mut buf = [0; 10];
        assert_eq!(receiver.read(id, &mut buf, W), Ok(1));
        assert_eq!(receiver.read(id, &mut buf, W), Ok(0));
    }
}

/// Without numbers the application would get them twice.
#[test]
fn old_versions_get_every_datagram_once() {
    let [a, b] = sessions();
    let settings = Settings::default();
    let new = settings.encode();
    let old = &new[..new.len() - 2];
    let connect = |session, side, params: &[u8]| {
        connect(session, side, address(0), params, settings, Codes::default())
    };
    let app = App::Datagrams(200, 10 * MS);
    let mut w = two([line(20.0, 50 * MS); 2], [20, 30], false, app, 1);
    w.flows[0].ends = [connect(a, false, old), connect(b, true, &new)];
    w.flows[0].ends.iter_mut().for_each(|e| e.add_remote(address(1), START));
    w.run(6 * SECOND);
    let f = &w.flows[0];
    assert!(f.written - f.read < 4 && f.read as usize == f.latencies.len());
    assert!(f.written > 390);
}
