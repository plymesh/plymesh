//! Policies decide which paths the data of an application takes.

use super::multipath::*;
use super::*;
use crate::nics::Nics;
use crate::policy::{Line as PolicyLine, Policy, Relays, Rules, Tier};
use plymesh_proto::control::Limit;
use plymesh_proto::identity::NodeId;
use plymesh_proto::{MAX_PACKET, RelayAddress, Relayed};
use std::collections::HashSet;
use std::net::IpAddr;

/// The lines `a`, `b` and `c` are the first paths of the simulation.
pub(super) fn policy() -> Policy {
    let network = |i: u8| PolicyLine::direct().peer_network([10, 0, i, 0].into(), 24);
    Policy::new().line("a", network(0)).line("b", network(1)).line("c", network(2))
}

pub(super) fn rules(policy: &Policy) -> Arc<Rules> {
    Arc::new(Rules::new(policy, Arc::default()).unwrap())
}

pub(super) fn relayed_by(relay: u64) -> Remote {
    let (local, peer) = (RelayAddress(1), RelayAddress(2));
    Remote::Relayed { relay, local, peer }
}

pub(super) fn relayed() -> Remote {
    relayed_by(7)
}

/// One connection over links with 10 Mbit/s each, where the first one has the lowest delay.
/// The paths are known after a second.
pub(super) fn world(paths: usize, app: App, policy: &Policy) -> World {
    let mut w = World::new(&vec![line(10.0, 50 * MS); paths], 1);
    let trips: Vec<_> = (0..paths as u64).map(|i| 20 + 15 * i).collect();
    w.add(&ways(&trips), app, Settings::default(), SECOND);
    w.flows[0].ends[0].set_policy(rules(policy), START);
    w
}

/// These rates, each from this many seconds after the start on.
pub(super) fn steady(rates: impl IntoIterator<Item = (u32, f64)>) -> App {
    let rates: Vec<_> = rates.into_iter().map(|(from, rate)| (from * SECOND, rate)).collect();
    App::Steady(Vec::leak(rates))
}

/// Megabits per second that were sent on each path between these times.
pub(super) fn used(w: &mut World, from: Duration, to: Duration) -> Vec<f64> {
    w.rates(from, to);
    let time = (to - from).as_secs_f64();
    let unused = vec![0; w.flows[0].ways.len()];
    let all = std::mem::replace(&mut w.flows[0].used, unused);
    all.into_iter().map(|bytes| bytes as f64 * 8e-6 / time).collect()
}

#[test]
fn the_rate_decides_which_lines_are_used() {
    let p = policy().tiers([
        Tier::fastest(["b"]),
        Tier::fastest(["a"]).from_mbit(3.0),
        Tier::aggregate(["a", "b", "c"]).from_mbit(8.0),
    ]);
    let mut w = world(3, steady([(0, 1.0), (3, 5.0), (6, 0.5)]), &p);
    let u = used(&mut w, SECOND, 4 * SECOND);
    assert!(u[0] < 0.1 && u[1] > 1.0 && u[2] < 0.1, "{u:?}");
    let traffic = |w: &World| w.flows[0].ends[0].traffic(w.now).remove(0);
    assert_eq!(traffic(&w).tier, 0);
    assert!((0.8..1.2).contains(&traffic(&w).mbit));
    // A moment later.
    let u = used(&mut w, 4200 * MS, 7 * SECOND);
    assert!(u[0] > 5.0 && u[1] < 0.1 && u[2] < 0.1, "{u:?}");
    let t = traffic(&w);
    assert_eq!((t.tier, t.changed.unwrap().0), (1, TierChange::RateRose));
    assert!(t.lines[0].0 == "a" && t.lines[0].1 > 4.0, "{t:?}");
    // It does not return at once.
    let u = used(&mut w, 7 * SECOND, 9400 * MS);
    assert!(u[0] > 0.5 && u[1] < 0.1, "{u:?}");
    let u = used(&mut w, 9800 * MS, 12 * SECOND);
    assert!(u[0] < 0.1 && u[1] > 0.5, "{u:?}");
    assert_eq!(traffic(&w).changed.unwrap().0, TierChange::RateFell);
}

#[test]
fn a_changing_rate_does_not_change_the_tier_all_the_time() {
    let p = policy().tiers([Tier::fastest(["a"]), Tier::fastest(["b"]).from_mbit(3.0)]);
    let count = |every: u32, low: f64| {
        let rates = (0..200).map(|i| (i * every, if i % 2 == 0 { 4.0 } else { low }));
        let mut w = world(2, steady(rates), &p);
        let (mut changes, mut last) = (0, 0);
        for i in 0..1200 {
            w.run(SECOND + i * 100 * MS);
            let tier = w.flows[0].ends[0].traffic(w.now)[0].tier;
            changes += u32::from(tier != last);
            last = tier;
        }
        changes
    };
    // Not low enough, or not for long enough.
    assert_eq!(count(4, 2.3), 1);
    assert_eq!(count(2, 0.1), 1);
    // Without a pause it would be 30 times.
    let n = count(4, 0.1);
    assert!((2..16).contains(&n), "{n}");
}

#[test]
fn the_highest_tier_that_fits_is_chosen_when_the_rate_falls() {
    let tiers = |i| Tier::fastest(["a"]).from_mbit(i);
    let p = policy().tiers([tiers(0.0), tiers(3.0), tiers(7.0)]);
    let mut w = world(1, steady([(0, 8.0), (4, 4.0), (6, 0.5)]), &p);
    let mut tiers = Vec::new();
    for i in 20..120 {
        w.run(i * 100 * MS);
        tiers.push(w.flows[0].ends[0].traffic(w.now)[0].tier);
    }
    tiers.dedup();
    assert_eq!(tiers, [2, 1, 0]);
}

#[test]
fn a_line_is_only_added_when_others_are_full() {
    let p = policy().tiers([Tier::overflow(["b", "a"])]);
    let rates = [(0, 6.0), (4, 15.0)];
    let mut w = world(2, steady(rates), &p);
    let u = used(&mut w, SECOND, 5 * SECOND);
    assert!(u[0] < 0.1 && u[1] > 6.0, "{u:?}");
    let u = used(&mut w, 7 * SECOND, 12 * SECOND);
    assert!(u[0] > 5.0 && u[1] > 9.0, "{u:?}");
    // The other way round, too.
    let mut w = world(2, steady(rates), &policy().tiers([Tier::overflow(["a", "b"])]));
    let u = used(&mut w, SECOND, 5 * SECOND);
    assert!(u[0] > 6.0 && u[1] < 0.1, "{u:?}");
}

/// It only takes a moment until the first line has sent it.
#[test]
fn a_little_at_once_does_not_fill_a_line() {
    let messages = App::Messages(40_000, 200 * MS);
    let p = policy().tiers([Tier::overflow(["a", "b"])]);
    let u = used(&mut world(2, messages, &p), 3 * SECOND, 8 * SECOND);
    assert!(u[0] > 1.6 && u[1] < 0.05, "{u:?}");
}

#[test]
fn a_slow_path_does_not_take_what_would_arrive_later() {
    let p = policy().tiers([Tier::aggregate(["a", "b"])]);
    // The first path needs 32 ms to send a message.
    for (trip, helps) in [(40, true), (200, false)] {
        let mut w = World::new(&[line(10.0, 50 * MS); 2], 1);
        let messages = App::Messages(40_000, 200 * MS);
        w.add(&ways(&[20, trip]), messages, Settings::default(), SECOND);
        w.flows[0].ends[0].set_policy(rules(&p), START);
        let u = used(&mut w, 3 * SECOND, 8 * SECOND);
        println!("{u:?}");
        assert!((u[1] > 0.05) == helps && (helps || u[1] < 0.01), "{u:?}");
    }
}

#[test]
fn lines_are_filled_in_the_order_of_the_policy() {
    // The first line has two paths, and the one of the second line is faster than one of them.
    let first = PolicyLine::direct().peer_network([10, 0, 0, 0].into(), 23);
    let p = policy().line("first", first).tiers([Tier::overflow(["first", "c"])]);
    let mut w = World::new(&[line(10.0, 50 * MS); 3], 1);
    w.add(&ways(&[20, 60, 30]), steady([(0, 15.0)]), Settings::default(), SECOND);
    w.flows[0].ends[0].set_policy(rules(&p), START);
    let u = used(&mut w, 4 * SECOND, 8 * SECOND);
    assert!(u[0] > 8.0 && u[1] > 4.0 && u[2] < 0.5, "{u:?}");
}

#[test]
fn paths_that_are_equally_fast_do_not_take_turns() {
    let p = policy().tiers([Tier::fastest(["a", "b"])]);
    for (second, moves) in [(18, false), (10, true)] {
        let mut w = World::new(&[line(10.0, 50 * MS); 2], 1);
        w.add(&ways(&[20, second]), steady([(0, 5.0)]), Settings::default(), SECOND);
        w.flows[0].ends[0].set_policy(rules(&p), START);
        let u = used(&mut w, 2 * SECOND, 6 * SECOND);
        assert!(u[usize::from(moves)] > 5.0 && u[usize::from(!moves)] < 0.1, "{u:?}");
    }
}

#[test]
fn tcp_and_several_relays_do_not_help() {
    let tcp = Remote::Stream { addr: "10.9.9.9:1".parse().unwrap(), connection: 1 };
    for (remotes, expected) in [
        ([address(0), tcp], [true, false]),
        // It was there first, and stays.
        ([tcp, address(0)], [false, true]),
        ([relayed(), relayed_by(8)], [true, false]),
        ([address(0), address(1)], [true, true]),
    ] {
        let mut w = World::new(&[line(10.0, 50 * MS); 2], 1);
        w.add_at(&remotes, &ways(&[20, 30]), App::Bulk, Settings::default(), SECOND);
        let u = used(&mut w, 2 * SECOND, 6 * SECOND);
        assert_eq!([u[0] > 5.0, u[1] > 5.0], expected, "{u:?}");
        let used = |i: usize| expected[i] || u[i] < 0.1;
        assert!(used(0) && used(1), "{u:?}");
    }
}

/// Although one relay is enough otherwise.
#[test]
fn a_path_that_the_policy_needs_is_looked_for() {
    let relays = Arc::new(Relays::default());
    let node = NodeId::from_bytes([8; 32]);
    relays.add(8, node);
    let chosen = Policy::new().line("x", PolicyLine::through(node)).tiers([Tier::fastest(["x"])]);
    for (p, expected) in [(Policy::new(), false), (chosen, true)] {
        let mut w = World::new(&[line(10.0, 50 * MS); 3], 1);
        let remotes = [address(0), relayed()];
        w.add_at(&remotes, &ways(&[20, 30]), steady([(0, 5.0)]), Settings::default(), SECOND);
        used(&mut w, SECOND, 30 * SECOND);
        let f = &mut w.flows[0];
        f.ways.push((2, 40 * MS));
        f.remotes.push(relayed_by(8));
        f.used.push(0);
        f.ends[0].set_policy(Arc::new(Rules::new(&p, relays.clone()).unwrap()), w.now);
        f.ends[0].add_remote(relayed_by(8), w.now);
        w.timers[0][0] = Some(w.now);
        let u = used(&mut w, 32 * SECOND, 36 * SECOND);
        assert_eq!([u[0] > 4.0, u[2] > 4.0], [!expected, expected], "{u:?}");
    }
}

#[test]
fn interfaces_may_get_other_names() {
    let mut w = World::new(&[line(10.0, 50 * MS)], 1);
    w.add(&ways(&[20]), steady([(0, 1.0)]), Settings::default(), SECOND);
    let wifi = PolicyLine::any().interface("wl*");
    let p = Policy::new().line("wifi", wifi).tiers([Tier::fastest(["wifi"])]);
    w.flows[0].ends[0].set_policy(rules(&p), START);
    for (i, (name, fails)) in [("eth0", true), ("wlan0", false)].into_iter().enumerate() {
        let ip = IpAddr::from([10, 0, 0, 9]);
        let names = vec![(ip, name.to_owned())];
        let nics = Nics {
            list: Vec::new(),
            source_of: Arc::new(move |_| Some(ip)),
            names,
            excluded: Vec::new(),
        };
        w.flows[0].ends[0].set_nics(Arc::new(nics), w.now);
        w.run((i as u32 + 2) * SECOND);
        assert_eq!(w.flows[0].ends[0].traffic(w.now)[0].lines_fail, fails);
    }
}

#[test]
fn full_lines_are_reported() {
    let p = policy().tiers([Tier::fastest(["a"]), Tier::aggregate(["a", "b"]).from_mbit(50.0)]);
    let mut w = world(2, App::Bulk, &p);
    w.run(4 * SECOND);
    let t = w.flows[0].ends[0].traffic(w.now).remove(0);
    assert!(t.is_full && t.tier == 0, "{t:?}");
    let mut w = world(2, steady([(0, 2.0)]), &p);
    w.run(4 * SECOND);
    assert!(!w.flows[0].ends[0].traffic(w.now)[0].is_full);
}

#[test]
fn a_limit_is_for_all_connections_together() {
    let limited = PolicyLine::direct().peer_network([10, 0, 1, 0].into(), 24).max_mbit(3.0);
    let p = Policy::new().line("mobile", limited).tiers([Tier::fastest(["mobile"])]);
    let r = rules(&p);
    let mut w = World::new(&[line(50.0, 50 * MS); 2], 1);
    for i in 0..4 {
        let f = w.add(&ways(&[10, 20]), App::Bulk, Settings::default(), i * 300 * MS);
        w.flows[f].ends[0].set_policy(r.clone(), START);
    }
    let rates = w.rates(3 * SECOND, 13 * SECOND);
    let all = w.flows.iter().map(|f| f.used[1]).sum::<u64>() as f64 * 8e-7;
    assert!((2.85..3.15).contains(&all), "{all}");
    // Everybody gets about the same.
    assert!(rates.iter().all(|r| (0.55..0.85).contains(r)), "{rates:?}");
    assert!(w.flows.iter().all(|f| f.used[0] < 100_000));
}

#[test]
fn a_limited_line_takes_its_share() {
    let limited = PolicyLine::direct().peer_network([10, 0, 1, 0].into(), 24).max_mbit(3.0);
    let p = Policy::new().line("mobile", limited);
    let mut w = world(2, App::Bulk, &p);
    let u = used(&mut w, 3 * SECOND, 13 * SECOND);
    assert!(u[0] > 9.0 && (2.7..3.15).contains(&u[1]), "{u:?}");
}

#[test]
fn a_limited_line_does_not_make_data_wait() {
    let limited = PolicyLine::direct().peer_network([10, 0, 0, 0].into(), 24).max_mbit(3.0);
    let p = policy().line("limited", limited).tiers([Tier::overflow(["limited", "b"])]);
    let mut w = world(2, App::Messages(3125, 5 * MS), &p);
    w.rates(3 * SECOND, 8 * SECOND);
    let l = &mut w.flows[0].latencies;
    l.sort_unstable();
    let median = l[l.len() / 2];
    assert!(median < 120 * MS, "{median:?}");
}

/// Another path is useless while the first one can take everything that the link can.
#[test]
fn a_new_policy_can_make_a_path_useful() {
    let mut w = World::new(&[line(10.0, 50 * MS)], 1);
    w.add(&[(0, 20 * MS), (0, 30 * MS)], App::Bulk, Settings::default(), SECOND);
    let u = used(&mut w, 25 * SECOND, 35 * SECOND);
    assert!(u[0] > 7.0 && u[1] < 2.0, "{u:?}");
    let limited = PolicyLine::direct().peer_network([10, 0, 0, 0].into(), 24).max_mbit(3.0);
    w.flows[0].ends[0].set_policy(rules(&Policy::new().line("limited", limited)), w.now);
    let u = used(&mut w, 37 * SECOND, 42 * SECOND);
    assert!((2.7..3.2).contains(&u[0]) && u[1] > 5.5, "{u:?}");
}

#[test]
fn messages_hardly_wait_when_the_chosen_path_fails() {
    for_all(8, |seed| {
        // It is not the one for control frames.
        let p = policy().tiers([Tier::fastest(["b"])]);
        let mut lines = [line(10.0, 50 * MS); 2];
        lines[1].down = Some((4 * SECOND, 300 * SECOND));
        let mut w = World::new(&lines, seed);
        let messages = App::Messages(300, 50 * MS);
        w.add(&ways(&[20, 25 + 2 * seed]), messages, Settings::default(), 2 * SECOND);
        w.flows[0].ends[0].set_policy(rules(&p), START);
        w.run(8 * SECOND);
        let l = &w.flows[0].latencies;
        let longest = *l.iter().max().unwrap();
        println!("{seed}: {longest:?}");
        assert!(l.len() > 110 && longest < 250 * MS, "{seed}: {} {longest:?}", l.len());
    });
}

/// A direct path that fails from 3 to 6 seconds after the start, and one through a relay.
fn with_relay(app: App, policy: &Policy) -> World {
    let direct = Line { down: Some((3 * SECOND, 6 * SECOND)), ..line(10.0, 50 * MS) };
    let mut w = World::new(&[direct, line(10.0, 50 * MS)], 1);
    let remotes = [address(0), relayed()];
    w.add_at(&remotes, &ways(&[20, 60]), app, Settings::default(), SECOND);
    w.flows[0].ends[0].set_policy(rules(policy), START);
    w
}

#[test]
fn data_never_takes_lines_that_are_denied() {
    let mut w = with_relay(App::Bulk, &Policy::new().deny(["relay"]));
    let u = used(&mut w, SECOND, 3 * SECOND);
    assert!(u[0] > 8.0 && u[1] < 0.05, "{u:?}");
    let u = used(&mut w, 3500 * MS, 6 * SECOND);
    assert!(u[1] < 0.05, "{u:?}");
    assert!(w.flows[0].ends[0].traffic(w.now)[0].lines_fail);
    let u = used(&mut w, 8 * SECOND, 10 * SECOND);
    assert!(u[0] > 8.0 && u[1] < 0.05, "{u:?}");
}

#[test]
fn data_waits_or_takes_another_line() {
    let direct = || Tier::aggregate(["direct"]);
    let mut w = with_relay(App::Bulk, &Policy::new().tiers([direct().or_wait()]));
    let u = used(&mut w, 3500 * MS, 6 * SECOND);
    assert!(u[1] < 0.05, "{u:?}");
    let mut w = with_relay(App::Bulk, &Policy::new().tiers([direct()]));
    let u = used(&mut w, 3500 * MS, 6 * SECOND);
    assert!(u[1] > 8.0, "{u:?}");
    let u = used(&mut w, 9 * SECOND, 11 * SECOND);
    assert!(u[0] > 8.0 && u[1] < 0.05, "{u:?}");
}

#[test]
fn a_relay_can_be_used_together_with_direct_paths() {
    let all = Policy::new().tiers([Tier::aggregate(["direct", "relay"])]);
    let u = used(&mut with_relay(App::Bulk, &all), 1500 * MS, 3 * SECOND);
    assert!(u[0] > 8.0 && u[1] > 7.0, "{u:?}");
    // Or alone.
    let relay = Policy::new().tiers([Tier::fastest(["relay"])]);
    let u = used(&mut with_relay(App::Bulk, &relay), 1500 * MS, 3 * SECOND);
    assert!(u[0] < 0.05 && u[1] > 7.0, "{u:?}");
}

/// What arrives with a direct path and a relay that passes on 4 Mbit/s, and how many packets
/// were dropped while it was measured.
fn with_limited_relay(mbit: f64, tells: bool, policy: &Policy, app: App) -> (f64, u64) {
    let mut w = World::new(&[line(mbit, 50 * MS), limiter(4.0)], 1);
    let relays = Arc::new(Relays::default());
    relays.add(7, NodeId::from_bytes([1; 32]));
    if tells {
        // The simulation does not count what is added for the relay.
        let rate = (500_000.0 * (1.0 + Relayed::OVERHEAD as f64 / MAX_PACKET as f64)) as u64;
        relays.set_limit(7, RelayAddress(1), Limit { rate, is_shared: true });
    }
    w.add_at(&[address(0), relayed()], &ways(&[20, 60]), app, Settings::default(), SECOND);
    w.flows[0].ends[0].set_policy(Arc::new(Rules::new(policy, relays).unwrap()), START);
    w.rates(3 * SECOND, 3 * SECOND);
    let before = w.dropped;
    (w.rates(3 * SECOND, 23 * SECOND)[0], w.dropped - before)
}

#[test]
fn a_relay_with_a_limit_does_no_harm() {
    let with =
        |lines: &[&str]| Policy::new().traffic("bulk", [Tier::aggregate(lines.iter().copied())]);
    for mbit in [3.0, 10.0, 50.0] {
        let (alone, _) = with_limited_relay(mbit, true, &with(&["direct"]), App::Bulk);
        for tells in [false, true] {
            let all = with(&["direct", "relay"]);
            let (together, dropped) = with_limited_relay(mbit, tells, &all, App::Bulk);
            assert!(together > alone + 3.0, "{mbit} {tells}: {together} {alone}");
            // Nodes that know the limit keep to it.
            assert!(!tells || dropped == 0 || mbit < 50.0, "{mbit}: {dropped}");
        }
    }
    let relay = with(&["relay"]);
    let (rate, dropped) = with_limited_relay(50.0, true, &relay, App::Bulk);
    assert!((3.6..4.0).contains(&rate) && dropped == 0, "{rate} {dropped}");
}

#[test]
fn nothing_is_lost_while_policies_change() {
    for_all(24, |seed| {
        let mut rng = Rng(seed);
        let mut lines = vec![line(10.0, 50 * MS); 4];
        for l in &mut lines {
            let from = rng.below(6000) as u32 * MS;
            l.down = (rng.below(2) == 0).then_some((from, from + rng.below(3000) as u32 * MS));
            l.loss = [0.0, 0.0, 0.02][rng.below(3) as usize];
        }
        let mut w = World::new(&lines, seed);
        let remotes = [address(0), address(1), address(2), relayed()];
        let trips = [0; 4].map(|_| 5 + rng.below(100));
        w.add_at(&remotes, &ways(&trips), App::File(6_000_000), Settings::default(), SECOND);
        let names = ["a", "b", "c", "direct", "relay", "all"];
        let mut datagrams = HashSet::new();
        for i in 0..80 {
            let mut some = || {
                let mut n: Vec<_> = names.into_iter().filter(|_| rng.below(3) == 0).collect();
                if n.is_empty() {
                    return vec!["all"];
                }
                let first = rng.below(n.len() as u64) as usize;
                n.rotate_left(first);
                n
            };
            let mut tiers = || {
                let tiers = [some(), some()].into_iter().enumerate().map(|(i, l)| {
                    let t = match l.join("").len() % 4 {
                        0 => Tier::fastest(l),
                        1 => Tier::overflow(l),
                        2 => Tier::duplicate(l).max_extra_mbit(10.0),
                        _ => Tier::aggregate(l),
                    };
                    t.from_mbit(5.0 * i as f64).or_wait()
                });
                tiers.collect::<Vec<_>>()
            };
            let mut p = match i % 3 {
                0 => policy().tiers(tiers()),
                1 => policy().traffic("bulk", tiers()).traffic("x", tiers()),
                _ => policy().traffic("x", tiers()).traffic("interactive", tiers()),
            };
            if i % 4 == 0 {
                p = p.deny([names[rng.below(5) as usize]]);
            }
            let id = w.flows[0].id;
            let [sender, receiver] = &mut w.flows[0].ends;
            if rng.below(2) == 0 {
                let stream = (rng.below(2) == 0).then_some(id);
                sender.set_class(stream, ["interactive", "bulk", "x"][rng.below(3) as usize]);
            }
            sender.set_policy(rules(&p), w.now);
            for n in 0..rng.below(20) as u8 {
                sender.send_datagram(&[i as u8, n]).unwrap();
            }
            while let Ok(d) = receiver.recv_datagram(W) {
                assert!(datagrams.insert(d), "{seed}: a datagram arrived twice");
            }
            w.run(i * 100 * MS + rng.below(100) as u32 * MS);
        }
        assert!(datagrams.len() > 200, "{seed}: {}", datagrams.len());
        w.flows[0].ends[0].set_policy(rules(&policy()), w.now);
        w.run(40 * SECOND);
        let f = &w.flows[0];
        assert!(f.finished.is_some(), "{seed}: {} of {}", f.read, f.written);
    });
}
