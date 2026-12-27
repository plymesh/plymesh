//! Which way nodes use to their relay.

use super::*;
use crate::{Line, Tier};

fn link(w: &World, node: usize) -> Option<Remote> {
    w.nodes[node].relays.values().next().unwrap().relay.link()
}

fn uses_udp(w: &World, node: usize) -> bool {
    link(w, node).is_some_and(|r| r.is_udp())
}

/// Until it does, and returns how long that took.
fn wait_for_udp(w: &mut World, node: usize, limit: Duration) -> Duration {
    let start = w.now;
    w.wait(limit, |w| uses_udp(w, node).then_some(w.now - start))
}

#[test]
fn websocket_is_the_last_resort() {
    let took = [(true, true), (false, true), (false, false)].map(|(udp, tcp)| {
        let mut w = World::new(2, 71);
        (w.udp_to_relay, w.tcp_to_relay) = (udp, tcp);
        let took =
            w.wait(5 * SECOND, |w| (0..2).all(|n| link(w, n).is_some()).then_some(w.now - START));
        assert_eq!((w.connections > 0, w.websockets > 0), (!udp, !tcp));
        assert_eq!(uses_udp(&w, 0), udp);
        let a = w.connect(0, w.by_relay(1)).unwrap();
        let b = w.accept(1);
        w.transfer((0, a), (1, b), 1 << 20, |_, _| {});
        took
    });
    assert!(took[0] < 200 * MS && took[1] < 1200 * MS && took[2] < 2200 * MS, "{took:?}");
}

/// Nodes with different kinds of connections to the relay reach each other.
#[test]
fn relayed_nodes_may_use_different_ways() {
    let mut w = World::new(3, 72);
    w.run(SECOND);
    assert!((0..3).all(|n| uses_udp(&w, n)));
    // Affects only new connections, because the relay stays.
    w.broken.extend([(1, RELAY), (RELAY, 1), (2, RELAY), (RELAY, 2)]);
    w.wait(20 * SECOND, |w| (!uses_udp(w, 1) && link(w, 1).is_some()).then_some(()));
    let pairs = [(0, 1), (1, 0), (1, 2)];
    for (a, b) in pairs {
        let c = w.connect(a, w.by_relay(b)).unwrap();
        let d = w.accept(b);
        w.transfer((a, c), (b, d), 200_000, |_, _| {});
        w.release((a, c));
        w.release((b, d));
        w.run(5 * SECOND);
    }
}

#[test]
fn sessions_return_to_udp_without_an_interruption() {
    for tcp in [true, false] {
        let mut w = World::new(2, 73);
        (w.udp_to_relay, w.tcp_to_relay) = (false, tcp);
        let a = w.connect(0, w.by_relay(1)).unwrap();
        let b = w.accept(1);
        assert!(!uses_udp(&w, 0) && !uses_udp(&w, 1));
        w.run(40 * SECOND);
        let handshakes = w.relay.handshakes;
        let lost = |w: &mut World| w.nodes[0].with(a, |c| c.stats().lost_packets).unwrap();
        let lost_before = lost(&mut w);
        let (mut last, mut longest, mut moved) = ((w.now, 0), Duration::ZERO, None);
        let mut window = 0;
        w.transfer((0, a), (1, b), 16 << 20, |w, received| {
            if received != last.1 {
                longest = longest.max(w.now - last.0);
                last = (w.now, received);
            }
            if received > 4 << 20 && !w.udp_to_relay {
                w.udp_to_relay = true;
                window = w.nodes[0].with(a, |c| c.stats().congestion_window).unwrap();
                let local =
                    Candidate { transport: Transport::Udp, addr: ([10, 9, 9, 9], 1).into() };
                (0..2).for_each(|n| w.nodes[n].set_local(vec![local], w.now));
            }
            if moved.is_none() && uses_udp(w, 0) && uses_udp(w, 1) {
                moved = Some(received);
            }
        });
        assert!(moved.is_some_and(|at| at < 8 << 20), "{moved:?}");
        assert!(longest < 200 * MS, "{longest:?}");
        // Packets that are still on their way arrive, but some seem lost because others
        // overtake them.
        let lost = lost(&mut w) - lost_before;
        assert!(
            lost as usize * plymesh_proto::MAX_PACKET < window,
            "{lost} packets lost, {window}"
        );
        // Neither side had to connect again, and TCP ends.
        assert_eq!(w.relay.handshakes, handshakes);
        w.run(12 * SECOND);
        assert!(w.tcp.is_empty() && w.idle.is_empty(), "{:?}", w.tcp);
        w.transfer((1, b), (0, a), 1 << 20, |_, _| {});
        // It still uses UDP after some time.
        w.run(100 * SECOND);
        assert!(uses_udp(&w, 0) && w.relay.handshakes == handshakes);
    }
}

#[test]
fn udp_is_tried_from_time_to_time() {
    let mut w = World::new(1, 74);
    w.udp_to_relay = false;
    w.run(300 * SECOND);
    let (link_before, handshakes) = (link(&w, 0).unwrap(), w.relay.handshakes);
    assert!(!link_before.is_udp());
    w.udp_to_relay = true;
    let took = wait_for_udp(&mut w, 0, 61 * SECOND);
    assert!(took > SECOND, "{took:?}");
    assert_eq!(w.relay.handshakes, handshakes);

    // In another network it may work at once.
    let mut w = World::new(1, 75);
    w.udp_to_relay = false;
    w.run(300 * SECOND);
    w.udp_to_relay = true;
    let local = Candidate { transport: Transport::Udp, addr: ([10, 9, 9, 9], 1).into() };
    w.nodes[0].set_local(vec![local], w.now);
    let took = wait_for_udp(&mut w, 0, SECOND);
    assert!(took < 100 * MS, "{took:?}");
}

#[test]
fn trying_udp_costs_little() {
    let mut w = World::new(1, 76);
    w.udp_to_relay = false;
    w.run(100 * SECOND);
    let (mut sent, datagrams) = (0, w.datagrams);
    for _ in 0..60_000 {
        let before = w.sequence;
        w.step();
        sent += w.sequence - before;
        if w.now > START + 700 * SECOND {
            break;
        }
    }
    // Pings over TCP every 15 seconds and their answers.
    assert!((70..100).contains(&sent), "{sent}");
    let datagrams = w.datagrams - datagrams;
    assert!((8..12).contains(&datagrams), "{datagrams}");
}

/// Otherwise everything but small packets would be lost.
#[test]
fn udp_for_small_packets_only_is_not_used() {
    let mut w = World::new(2, 77);
    w.max_to_relay = 1100;
    let a = w.connect(0, w.by_relay(1)).unwrap();
    let b = w.accept(1);
    for _ in 0..10 {
        w.run(20 * SECOND);
        assert!(!uses_udp(&w, 0));
    }
    w.transfer((0, a), (1, b), 1 << 20, |_, _| {});
    w.max_to_relay = usize::MAX;
    wait_for_udp(&mut w, 0, 61 * SECOND);
}

#[test]
fn unreliable_udp_is_left_alone() {
    let mut w = World::new(1, 78);
    let (mut changes, mut was_udp) = (0, true);
    // It works for 20 seconds and then fails for 20 seconds, again and again.
    for second in 0..6000 {
        w.udp_to_relay = second / 20 % 2 == 0;
        w.run(SECOND);
        if link(&w, 0).is_some() && uses_udp(&w, 0) != was_udp {
            was_udp = !was_udp;
            changes += 1;
        }
    }
    assert!((20..30).contains(&changes), "{changes} changes");
    assert!(!uses_udp(&w, 0));
    // If it works for a long time, the next failure counts as the first one.
    w.udp_to_relay = true;
    wait_for_udp(&mut w, 0, 11 * 60 * SECOND);
    w.run(11 * 60 * SECOND);
    w.udp_to_relay = false;
    w.wait(20 * SECOND, |w| (link(w, 0).is_some() && !uses_udp(w, 0)).then_some(()));
    w.udp_to_relay = true;
    let took = wait_for_udp(&mut w, 0, 40 * SECOND);
    assert!(took > 20 * SECOND, "{took:?}");
}

/// What happened in the old network does not matter in the new one.
#[test]
fn a_new_network_gets_a_new_chance() {
    let mut w = World::new(1, 89);
    w.run(5 * SECOND);
    w.udp_to_relay = false;
    w.wait(30 * SECOND, |w| (!w.tcp.is_empty()).then_some(()));
    // While the session is still being made.
    assert!(link(&w, 0).is_none());
    let local = Candidate { transport: Transport::Udp, addr: ([10, 9, 9, 9], 1).into() };
    w.nodes[0].set_local(vec![local], w.now);
    w.wait(SECOND, |w| link(w, 0).map(drop));
    assert!(!uses_udp(&w, 0));
    w.udp_to_relay = true;
    wait_for_udp(&mut w, 0, 3 * SECOND);
}

#[test]
fn nobody_waits_for_udp_if_it_did_not_work_before() {
    for tcp in [true, false] {
        let mut w = World::new(1, 79);
        (w.udp_to_relay, w.tcp_to_relay) = (false, tcp);
        w.run(5 * SECOND);
        let start = w.now;
        w.restart_relay();
        let online = |w: &mut World| {
            (!w.relay.clients.is_empty() && link(w, 0).is_some()).then_some(w.now - start)
        };
        // The first failure is followed by a short pause.
        let took = w.wait(5 * SECOND, online);
        assert!(took < 700 * MS, "{took:?}");
    }
}

/// After a network without UDP comes one that refuses everything else.
#[test]
fn udp_gets_a_chance_after_some_failures() {
    let mut w = World::new(1, 95);
    w.udp_to_relay = false;
    w.run(5 * SECOND);
    (w.udp_to_relay, w.tcp_to_relay, w.websocket_to_relay) = (true, false, false);
    w.restart_relay();
    w.wait(10 * SECOND, |w| (uses_udp(w, 0) && !w.relay.clients.is_empty()).then_some(()));
}

/// The relay refuses connections while it starts.
#[test]
fn a_relay_that_returns_is_found_soon() {
    for (down, kind) in (1..12).flat_map(|down| [(down, 0), (down, 1), (down, 2)]) {
        let mut w = World::new(1, 82);
        let silent = kind == 1;
        (w.udp_to_relay, w.tcp_is_silent) = (false, silent);
        w.run(5 * SECOND);
        w.restart_relay();
        // Something in front of it may still accept connections.
        (w.relay_up, w.hangs_up) = (kind == 2, kind == 2);
        w.run(MS * 250 * down);
        (w.relay_up, w.hangs_up) = (true, false);
        let up = w.now;
        let took = w.wait(12 * SECOND, |w| {
            (!w.relay.clients.is_empty() && link(w, 0).is_some()).then_some(w.now - up)
        });
        // The pause grows with the outage.
        let limit = SECOND.max(MS * 500 * down) + if silent { 6 * SECOND } else { Duration::ZERO };
        assert!(took < limit, "{took:?} after {down} {kind}");
    }
}

#[test]
fn slow_networks_get_more_time() {
    let mut w = World::new(1, 84);
    w.udp_to_relay = false;
    w.tcp_delay = 2500 * MS;
    w.wait(60 * SECOND, |w| link(w, 0).map(drop));
    let mut w = World::new(1, 85);
    w.relay_delay = 2500 * MS;
    w.tcp_is_silent = true;
    w.wait(60 * SECOND, |w| link(w, 0).map(drop));
    // Until the connection is made, there is nothing to give up.
    let mut w = World::new(1, 86);
    w.udp_to_relay = false;
    w.tcp_setup = 6 * SECOND;
    w.wait(8 * SECOND, |w| link(w, 0).map(drop));
    assert_eq!(w.resolved, 1);
    // Not even if UDP gets no time and TCP has failed.
    (w.tcp_to_relay, w.tcp_setup) = (false, 500 * MS);
    w.restart_relay();
    w.wait(2 * SECOND, |w| (!w.relay.clients.is_empty()).then_some(()));
    assert_eq!(w.resolved, 2);
}

#[test]
fn all_addresses_of_a_relay_are_tried() {
    let mut w = World::new(1, 87);
    w.udp_to_relay = false;
    w.relay_addrs = vec![nowhere(), nowhere(), nowhere(), addr(RELAY)];
    let start = w.now;
    let mut took = || w.wait(9 * SECOND, |w| link(w, 0).map(|_| w.now - start));
    assert!((1750 * MS..1900 * MS).contains(&took()), "{:?}", took());
    // Also if UDP gets no time, and the first ones refuse connections.
    w.restart_relay();
    w.wait(SECOND, |w| link(w, 0).is_none().then_some(()));
    w.wait(2 * SECOND, |w| link(w, 0).map(drop));
    assert_eq!(w.resolved, 2);
}

#[test]
fn nothing_is_left_of_the_old_connection() {
    let mut w = World::new(1, 88);
    w.udp_to_relay = false;
    w.run(5 * SECOND);
    w.udp_to_relay = true;
    wait_for_udp(&mut w, 0, 20 * SECOND);
    assert_eq!(w.tcp.len(), 1);
    let now = w.now;
    w.nodes[0].leave_relays(now);
    w.run(100 * MS);
    assert!(w.tcp.is_empty());
}

/// Nobody answers over UDP, and all else is refused at once.
#[test]
fn slow_udp_gets_its_time() {
    let mut w = World::new(1, 83);
    w.relay_delay = 700 * MS;
    w.tcp_to_relay = false;
    // The connection is made, but ends before the relay has answered.
    for _ in 0..200 {
        w.run(20 * MS);
        let all: Vec<_> = w.tcp.keys().copied().collect();
        all.into_iter().for_each(|c| w.end_tcp(c, None));
    }
    w.wait(SECOND, |w| uses_udp(w, 0).then_some(()));
    assert_eq!(w.resolved, 1);
}

/// A question of the relay that arrives over UDP may come after the session has ended or
/// moved, and the connection that is left may break.
#[test]
fn moving_can_go_wrong() {
    for ms in 0..60 {
        let mut w = World::new(1, 80);
        w.udp_to_relay = false;
        w.run(5 * SECOND);
        w.udp_to_relay = true;
        let local = Candidate { transport: Transport::Udp, addr: ([10, 9, 9, 9], 1).into() };
        w.nodes[0].set_local(vec![local], w.now);
        w.run(MS * ms);
        match ms % 3 {
            0 => w.udp_to_relay = false,
            1 => w.restart_relay(),
            _ => {
                let all: Vec<_> = w.tcp.keys().copied().collect();
                all.into_iter().for_each(|c| w.end_tcp(c, None));
            }
        }
        w.wait(20 * SECOND, |w| {
            let works = link(w, 0).is_some_and(|l| {
                w.relay
                    .clients
                    .keys()
                    .any(|r| r.is_udp() == l.is_udp() && (w.udp_to_relay || !r.is_udp()))
            });
            works.then_some(())
        });
        w.run(12 * SECOND);
        assert_eq!(w.tcp.len(), usize::from(!uses_udp(&w, 0)), "after {ms} ms");
    }
}

/// While the relay is only reachable over TCP, it still helps with direct connections if it
/// receives datagrams.
#[test]
fn datagrams_show_the_address_even_if_they_are_not_used() {
    let mut w = World::without_relay(0, 81);
    let n = w.add_nat(NatKind::Port, 1)[0];
    w.max_to_relay = 1100;
    w.run(5 * SECOND);
    assert!(!uses_udp(&w, n) && w.nodes[n].observed().next().is_none());
    w.max_to_relay = usize::MAX;
    w.broken.insert((RELAY, n));
    w.wait(61 * SECOND, |w| w.nodes[n].observed().next().map(drop));
    assert!(!uses_udp(&w, n));
}

/// A node with a proxy, in a network that lets nothing else through.
fn behind_a_proxy(seed: u64) -> World {
    let mut w = World::new(1, seed);
    let relay = (w.relay_addr(), vec![Access::Listed]);
    let proxy = Some("proxy.test:3128".parse().unwrap());
    w.add(Options { proxy, ..options(new_key(), vec![relay]) });
    (w.udp_to_relay, w.tcp_to_relay, w.websocket_to_relay) = (false, false, false);
    w
}

fn uses_proxy(w: &World, node: usize) -> bool {
    link(w, node).and_then(|r| r.addr()) == Some(proxy_addr())
}

/// Until node 1 is connected. Returns how long that took.
fn wait_for_proxy(w: &mut World, limit: Duration) -> Duration {
    let start = w.now;
    w.wait(limit, |w| uses_proxy(w, 1).then_some(w.now - start))
}

#[test]
fn a_proxy_helps_where_nothing_else_works() {
    let mut w = behind_a_proxy(90);
    let took = wait_for_proxy(&mut w, 5 * SECOND);
    assert!((2000 * MS..2200 * MS).contains(&took), "{took:?}");
    assert!(link(&w, 0).is_none());
    // Next time at once.
    w.restart_relay();
    w.wait(SECOND, |w| link(w, 1).is_none().then_some(()));
    let took = wait_for_proxy(&mut w, 5 * SECOND);
    assert!(took < 700 * MS, "{took:?}");
    // The other node uses UDP, and data arrives.
    w.udp_to_relay = true;
    w.broken.extend([(1, RELAY), (RELAY, 1)]);
    w.wait(20 * SECOND, |w| link(w, 0).map(drop));
    let a = w.connect(0, w.by_relay(1)).unwrap();
    let b = w.accept(1);
    w.transfer((0, a), (1, b), 1 << 20, |_, _| {});
    // UDP is still tried, but at the address of the relay.
    assert!(uses_proxy(&w, 1));
    w.broken.clear();
    wait_for_udp(&mut w, 1, 61 * SECOND);
    w.transfer((1, b), (0, a), 1 << 20, |_, _| {});
}

#[test]
fn a_proxy_is_not_used_without_need() {
    let mut w = behind_a_proxy(91);
    w.udp_to_relay = true;
    w.run(60 * SECOND);
    assert!(uses_udp(&w, 1) && w.by_proxy == 0);
}

/// Networks with a proxy often know no names from outside.
#[test]
fn a_proxy_needs_no_addresses() {
    for delay in [Duration::ZERO, 8 * SECOND] {
        let mut w = behind_a_proxy(92);
        (w.resolvable, w.resolve_delay) = (false, delay);
        w.step();
        assert!(w.nodes[1].next_wakeup() <= START + SECOND);
        let took = wait_for_proxy(&mut w, 5 * SECOND);
        // At once if it is clear that there are none.
        let limit = if delay.is_zero() { 200 * MS } else { 1200 * MS };
        assert!(took < limit, "{took:?}");
        w.run(100 * SECOND);
        assert_eq!((uses_proxy(&w, 1), w.by_proxy), (true, 1));
        // Nothing may be sent to the proxy over UDP.
        assert_eq!(w.datagrams, 0);
        w.restart_relay();
        w.wait(SECOND, |w| link(w, 1).is_none().then_some(()));
        wait_for_proxy(&mut w, 2 * SECOND);
    }
}

/// The names are resolved after the proxy was started, or even after it was successful.
#[test]
fn late_addresses_are_used() {
    for (delay, proxy_works) in [(1500 * MS, false), (1005 * MS, true), (3 * SECOND, true)] {
        let mut w = behind_a_proxy(93);
        (w.resolve_delay, w.proxy_works, w.udp_to_relay) = (delay, proxy_works, true);
        let took = wait_for_udp(&mut w, 1, 5 * SECOND);
        assert!(took >= delay && took < delay + 200 * MS, "{took:?} {delay:?}");
        assert_eq!(w.by_proxy, 1);
    }
    // The proxy is not asked again when there is more to try.
    let mut w = behind_a_proxy(96);
    (w.resolve_delay, w.proxy_works, w.websocket_to_relay) = (1500 * MS, false, true);
    w.wait(5 * SECOND, |w| link(w, 1).map(drop));
    assert_eq!(w.by_proxy, 1);
}

/// It refuses, or it accepts but the relay does not answer.
#[test]
fn a_broken_proxy_does_no_harm() {
    for hangs_up in [false, true] {
        let mut w = behind_a_proxy(94);
        (w.proxy_works, w.hangs_up) = (hangs_up, hangs_up);
        w.run(20 * SECOND);
        assert!(link(&w, 1).is_none() && w.by_proxy > 1);
        w.hangs_up = false;
        w.websocket_to_relay = true;
        w.proxy_works = false;
        w.wait(20 * SECOND, |w| link(w, 1).map(drop));
        assert!(!uses_proxy(&w, 1));
    }
}

/// Without addresses, there is nothing to wait for.
#[test]
fn a_proxy_that_returns_is_found_soon() {
    let mut w = behind_a_proxy(97);
    (w.resolvable, w.proxy_works) = (false, false);
    w.run(8 * SECOND);
    assert_eq!(w.by_proxy, 5);
}

/// Whatever happened before, a node with a proxy finds the only way that is left.
#[test]
fn any_way_is_found_after_any_change() {
    for seed in 0..200 {
        let mut w = behind_a_proxy(1000 + seed);
        let mut events = Vec::new();
        for _ in 0..w.rng.below(30) {
            let event = w.rng.below(9);
            events.push((w.now, event));
            match event {
                0 => w.udp_to_relay = !w.udp_to_relay,
                1 => w.tcp_to_relay = !w.tcp_to_relay,
                2 => w.websocket_to_relay = !w.websocket_to_relay,
                3 => w.proxy_works = !w.proxy_works,
                4 => w.resolvable = !w.resolvable,
                5 => w.resolve_delay = MS * w.rng.below(10_000) as u32,
                6 => w.hangs_up = !w.hangs_up,
                7 => w.restart_relay(),
                _ => {
                    let local = ([10, 9, 9, w.rng.below(200) as u8], 1).into();
                    let local = Candidate { transport: Transport::Udp, addr: local };
                    w.nodes[1].set_local(vec![local], w.now);
                }
            }
            let ms = w.rng.below(6000) as u32;
            w.run(MS * ms);
        }
        let left = w.rng.below(4);
        (w.udp_to_relay, w.tcp_to_relay) = (left == 0, left == 1);
        (w.websocket_to_relay, w.proxy_works) = (left == 2, left == 3);
        w.hangs_up = false;
        w.resolvable = left != 3 || w.rng.below(2) == 0;
        w.resolve_delay = w.resolve_delay.min(5 * SECOND);
        // What was made in another way may still be there.
        w.restart_relay();
        w.run(SECOND);
        let start = w.now;
        while !(link(&w, 1).is_some() && !w.relay.clients.is_empty()) {
            assert!(w.now < start + 45 * SECOND, "seed {seed}, only {left}: {events:?}");
            w.step();
        }
        assert_eq!(uses_proxy(&w, 1), left == 3, "seed {seed}");
    }
}

fn relay_of_path(p: &PathInfo) -> Option<NodeId> {
    match p.route {
        Route::Relay(id) => Some(id),
        _ => None,
    }
}

/// Two nodes that use both relays.
fn with_two_relays(seed: u64, direct: bool) -> (World, [(usize, ConnectionId); 2]) {
    with_relays(seed, direct, true)
}

/// The second one may start later.
fn with_relays(seed: u64, direct: bool, second_up: bool) -> (World, [(usize, ConnectionId); 2]) {
    let mut w = World::new(0, seed);
    (w.udp_direct, w.second_up) = (direct, second_up);
    let both = [w.relay_addr(), w.second_addr()].map(|r| (r, vec![Access::Listed]));
    let nodes = [(); 2].map(|()| w.add(options(new_key(), both.to_vec())));
    w.run(SECOND);
    let ends = connected(&mut w, nodes[0], nodes[1]);
    w.run(2 * SECOND);
    (w, ends)
}

fn relays_in_use(w: &World, (node, id): (usize, ConnectionId)) -> usize {
    let paths = w.nodes[node].paths(id);
    paths.iter().filter_map(relay_of_path).collect::<HashSet<_>>().len()
}

#[test]
fn a_second_relay_is_ready_if_there_is_no_direct_path() {
    for seed in 0..10 {
        let (w, ends) = with_two_relays(seed, false);
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 2));
        let (w, ends) = with_two_relays(seed, true);
        assert!(ends.iter().all(|e| is_direct(&w, *e) && relays_in_use(&w, *e) >= 1));
    }
}

/// Small amounts take both ways, so nothing is lost and nothing has to be repeated.
#[test]
fn nothing_is_lost_when_one_of_two_relays_stops() {
    for seed in 0..10 {
        for first in [true, false] {
            let (mut w, ends) = with_two_relays(seed, false);
            let [(a, id), (b, other)] = ends;
            let mut received = BTreeSet::new();
            for i in 0..600u32 {
                if i == 200 {
                    let t = w.nodes[a].traffic(id, w.now).unwrap().remove(0);
                    assert_eq!(t.protection, Some(crate::transport::Protection::Relay));
                    if first {
                        w.relay_up = false;
                    } else {
                        w.second_up = false;
                    }
                }
                let data = [&i.to_be_bytes()[..], &[0; 200]].concat();
                assert!(w.nodes[a].with(id, |c| c.send_datagram(&data)).unwrap().unwrap());
                w.run(10 * MS);
                let next = |w: &mut World| {
                    w.nodes[b].with(other, |c| c.recv_datagram(Waker::noop())).unwrap().ok()
                };
                while let Some(d) = next(&mut w) {
                    received.insert(u32::from_be_bytes(d[..4].try_into().unwrap()));
                }
            }
            let missing: Vec<_> = (0..590).filter(|i| !received.contains(i)).collect();
            assert!(missing.is_empty(), "{missing:?} {seed} {first}");
            // Both are used again when it is back.
            w.run(20 * SECOND);
            assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 1));
            (w.relay_up, w.second_up) = (true, true);
            w.run(100 * SECOND);
            assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 2), "{seed} {first}");
        }
    }
}

/// Large amounts go on after a short pause.
#[test]
fn connections_change_to_the_other_relay() {
    for seed in 0..10 {
        let (mut w, ends) = with_two_relays(seed, false);
        let (mut last, mut longest) = ((w.now, 0), Duration::ZERO);
        w.transfer(ends[0], ends[1], 6 << 20, |w, received| {
            w.relay_up = received < 1 << 20;
            if received > last.1 {
                longest = longest.max(w.now - last.0);
                last = (w.now, received);
            }
        });
        assert!(longest < 700 * MS, "{longest:?} {seed}");
    }
}

/// The direct path fails, and the only known relay as well.
#[test]
fn another_relay_is_found_later() {
    for seed in 0..10 {
        let (mut w, ends) = with_two_relays(seed, true);
        w.relay_up = false;
        w.run(100 * SECOND);
        w.udp_direct = false;
        w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 1));
        w.relay_up = true;
        w.run(100 * SECOND);
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 2), "{seed}");
    }
}

#[test]
fn relays_that_start_later_are_used() {
    for seed in 0..10 {
        let (mut w, ends) = with_relays(seed, false, false);
        w.run(200 * SECOND);
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 1));
        w.second_up = true;
        w.run(130 * SECOND);
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 2), "{seed}");
        // There was enough with a direct path and one relay, until that one stopped.
        let (mut w, ends) = with_relays(seed, true, false);
        w.run(100 * SECOND);
        w.second_up = true;
        w.run(130 * SECOND);
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 1));
        w.relay_up = false;
        w.run(130 * SECOND);
        assert!(ends.iter().all(|e| relays_in_use(&w, *e) == 1), "{seed}");
        w.udp_direct = false;
        w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
    }
}

// Relays that exchange packets

/// The first node uses the first relay, and the second node the other one.
fn at_two_relays(seed: u64, direct: bool) -> (World, [usize; 2]) {
    let mut w = World::new(1, seed);
    (w.udp_direct, w.peered) = (direct, true);
    let relay = (w.second_addr(), vec![Access::Listed]);
    let b = w.add(options(new_key(), vec![relay]));
    w.run(SECOND);
    (w, [0, b])
}

fn forwarded(w: &World, (node, id): (usize, ConnectionId)) -> Vec<bool> {
    let paths = w.nodes[node].paths(id);
    let relayed = paths.iter().filter(|p| relay_of_path(p).is_some());
    relayed.map(|p| p.through_several_relays).collect()
}

#[test]
fn nodes_at_different_relays_are_connected() {
    for seed in 0..10 {
        for direct in [false, true] {
            let (mut w, [a, b]) = at_two_relays(seed, direct);
            // Without knowing where the other node is.
            let ends = connected(&mut w, a, b);
            w.run(5 * SECOND);
            for end in ends {
                assert_eq!(is_direct(&w, end), direct);
                assert_eq!(forwarded(&w, end), [true]);
            }
            w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
        }
    }
}

/// Also through the relay of this node if the address names another one.
#[test]
fn both_ways_to_a_node_at_another_relay_are_used() {
    for seed in 0..10 {
        let (mut w, [a, b]) = at_two_relays(seed, false);
        let to = w.by_relay(b).with_relay(w.second_addr());
        let id = w.connect(a, to.clone()).unwrap();
        w.run(5 * SECOND);
        let end = (a, id);
        assert_eq!(relays_in_use(&w, end), 2);
        assert_eq!(forwarded(&w, end).iter().filter(|f| **f).count(), 1);
        // Both depend on the relay of the peer.
        let t = w.nodes[a].traffic(id, w.now).unwrap().remove(0);
        assert_eq!(t.protection, Some(crate::transport::Protection::Path));
        w.relay_up = false;
        w.run(60 * SECOND);
        assert_eq!(forwarded(&w, end), [false]);

        // The other relay lets only its own nodes in.
        let (mut w, [a, b]) = at_two_relays(seed, false);
        w.second.refuse = true;
        let ends = connected(&mut w, a, b);
        assert_eq!(forwarded(&w, ends[0]), [true]);
        let (mut w, [a, b]) = at_two_relays(seed, false);
        let to = w.by_relay(b).with_relay(w.second_addr());
        w.second.refuse = true;
        let id = w.connect(a, to.clone()).unwrap();
        assert_eq!(forwarded(&w, (a, id)), [true]);
        // Nobody waits if neither of them helps.
        let (mut w, [a, _]) = at_two_relays(seed, false);
        w.second.refuse = true;
        let to: NodeAddr = new_key().node_id().into();
        let started = w.now;
        let refused = Err(ConnectError::RelayRefused(Refusal::NotAllowed));
        assert_eq!(w.connect(a, to.clone().with_relay(w.second_addr())), refused);
        assert!(w.now < started + SECOND);
        // Not even if the last answer comes from its own relay.
        let (mut w, [a, _]) = at_two_relays(seed, false);
        (w.relay_up, w.second.refuse) = (false, true);
        w.run(60 * SECOND);
        let to = to.with_relay(w.second_addr());
        w.nodes[a].connect(to.clone(), PROTOCOL, w.now).unwrap();
        w.run(2 * SECOND);
        let result = w.nodes[a].poll_connect(to.node, PROTOCOL, Waker::noop());
        assert_eq!(result, None);
        w.relay_up = true;
        assert_eq!(w.connect(a, to), refused);
    }
}

#[test]
fn policies_can_name_the_relay_of_the_peer() {
    for seed in 0..10 {
        let (mut w, [a, b]) = at_two_relays(seed, true);
        let ends = connected(&mut w, a, b);
        w.run(5 * SECOND);
        assert!(is_direct(&w, ends[0]));
        for (exit, works) in [(w.second_addr().node, true), (w.relay_addr().node, false)] {
            let policy = Policy::new()
                .line("far", Line::any().exit_relay(exit))
                .tiers([Tier::fastest(["far"]).or_wait()]);
            w.nodes[a].set_policy(&policy, w.now).unwrap();
            w.run(3 * SECOND);
            let t = w.nodes[a].traffic(ends[0].1, w.now).unwrap().remove(0);
            assert_eq!(t.lines_fail, !works);
        }
    }
}

/// Nobody has to connect again if nodes get another relay before they lose the old one.
#[test]
fn connections_move_to_a_new_relay() {
    for seed in 0..10 {
        let mut w = World::new(2, seed);
        let a = w.connect(0, w.by_relay(1)).unwrap();
        let b = w.accept(1);
        let (old, new) = (w.relay_addr(), w.second_addr());
        for n in 0..2 {
            w.nodes[n].set_relay(new.clone(), vec![Access::Listed], w.now).unwrap();
        }
        w.run(5 * SECOND);
        for n in 0..2 {
            assert!(w.nodes[n].remove_relay(&old.node, w.now));
        }
        let (mut last, mut longest) = ((w.now, 0), Duration::ZERO);
        w.transfer((0, a), (1, b), 1 << 20, |w, received| {
            if received != last.1 {
                longest = longest.max(w.now - last.0);
                last = (w.now, received);
            }
        });
        assert!(longest < 2 * SECOND, "{longest:?}");
        w.release((0, a));
        w.release((1, b));
        w.assert_clean();
    }
}
