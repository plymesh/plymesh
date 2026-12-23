//! Which way nodes use to their relay.

use super::*;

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
        w.transfer((0, a), (1, b), 16 << 20, |w, received| {
            if received != last.1 {
                longest = longest.max(w.now - last.0);
                last = (w.now, received);
            }
            if received > 4 << 20 && !w.udp_to_relay {
                w.udp_to_relay = true;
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
        assert!(lost < 1000, "{lost} packets lost");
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
