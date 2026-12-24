//! Nodes that reach one relay over several network interfaces at the same time.

use super::interfaces::{End, PORT, longest_pause};
use super::*;
use crate::policy::{Line, Tier};
use crate::transport::Protection;

impl World {
    /// Two nodes that can only use the relay.
    fn relayed(seed: u64, cards: [&[Option<NatKind>]; 2], features: &[u8]) -> (Self, [End; 2]) {
        let mut w = Self::new(0, seed);
        w.relay = FakeRelay::with_features(w.relay.key.clone(), features);
        let nodes = cards.map(|nats| w.add_with_cards(nats));
        let ends = connected(&mut w, nodes[0], nodes[1]);
        w.run(4 * SECOND);
        (w, ends)
    }

    /// The interfaces of all paths, sorted.
    fn ways(&self, end: End) -> Vec<String> {
        let paths = self.nodes[end.0].paths(end.1);
        assert!(paths.iter().all(|p| matches!(p.route, Route::Relay(_))), "{paths:?}");
        let all: BTreeSet<_> = paths.into_iter().map(|p| p.interface.unwrap()).collect();
        all.into_iter().collect()
    }
}

const WAYS: &[u8] = &[control::feature::WAYS];

#[test]
fn relayed_connections_use_every_interface() {
    let kinds: [&[_]; 3] = [&[None; 2], &[PORT; 2], &[None, PORT]];
    for (seed, a) in kinds.into_iter().enumerate() {
        for b in kinds {
            let (w, ends) = World::relayed(seed as u64, [a, b], WAYS);
            for end in ends {
                assert_eq!(w.ways(end), ["eth0", "eth1"]);
                let paths = w.nodes[end.0].paths(end.1);
                assert!((2..=4).contains(&paths.len()), "{paths:#?}");
            }
            assert_eq!(w.relay.handshakes, 2);
            assert_eq!(w.relay.ways.len(), 2);
        }
    }
}

#[test]
fn three_interfaces_are_fine() {
    let (w, ends) = World::relayed(1, [&[None; 3], &[None; 3]], WAYS);
    for end in ends {
        assert_eq!(w.ways(end), ["eth0", "eth1", "eth2"]);
        assert!(w.nodes[end.0].paths(end.1).len() <= 9);
    }
    assert_eq!(w.relay.ways.len(), 4);
}

/// One node has only one interface, and still both of the other are used.
#[test]
fn one_side_is_enough() {
    let (mut w, ends) = World::relayed(2, [&[None; 2], &[None]], WAYS);
    assert_eq!(w.ways(ends[0]), ["eth0", "eth1"]);
    assert_eq!(w.nodes[ends[1].0].paths(ends[1].1).len(), 2);
    assert_eq!(w.relay.ways.len(), 1);
    for (from, to) in [(0, 1), (1, 0)] {
        let pause = longest_pause(&mut w, [ends[from], ends[to]], |w| w.plug(ends[0].0, 0, false));
        assert!(pause < 450 * MS, "{pause:?}");
        w.plug(ends[0].0, 0, true);
        w.run(5 * SECOND);
        assert_eq!(w.ways(ends[0]), ["eth0", "eth1"]);
    }
    assert_eq!(w.relay.handshakes, 2);
}

#[test]
fn relays_and_nodes_without_ways_work_as_before() {
    let (mut w, ends) = World::relayed(3, [&[None; 2], &[None; 2]], &[]);
    assert!(w.relay.ways.is_empty());
    assert!(ends.iter().all(|e| w.nodes[e.0].paths(e.1).len() == 1));
    longest_pause(&mut w, ends, |w| w.plug(ends[0].0, 0, false));
    assert_eq!(w.relay.handshakes, 2);
    let (w, ends) = World::relayed(3, [&[None], &[None]], WAYS);
    assert!(w.relay.ways.is_empty());
    assert!(ends.iter().all(|e| w.nodes[e.0].paths(e.1).len() == 1));
}

/// How long it takes to send 8 MiB if every interface carries 10 Mbit/s.
fn time_to_send(features: &[u8], ends: impl Fn([End; 2]) -> [End; 2]) -> Duration {
    let (mut w, all) = World::relayed(4, [&[None; 2], &[None; 2]], features);
    for c in w.cards.values_mut().flatten() {
        c.rate = Some(1_250_000);
    }
    let [a, b] = ends(all);
    let start = w.now;
    w.transfer(a, b, 8 << 20, |_, _| {});
    w.now - start
}

#[test]
fn interfaces_add_up() {
    let one = time_to_send(&[], |e| e);
    assert!(one > 6700 * MS, "{one:?}");
    for ends in [|e: [End; 2]| e, |[a, b]: [End; 2]| [b, a]] {
        let two = time_to_send(WAYS, ends);
        assert!(two < one * 6 / 10, "{two:?} instead of {one:?}");
    }
}

#[test]
fn losing_an_interface_does_not_interrupt_relayed_connections() {
    for seed in 0..10 {
        for nats in [[None; 2], [PORT; 2]] {
            for (lost, card, silent) in
                (0..8).map(|i| ([0, 1][i & 1], [0, 1][i >> 1 & 1], i & 4 > 0))
            {
                let (mut w, ends) = World::relayed(seed, [&nats, &nats], WAYS);
                let n = ends[lost].0;
                let pause = longest_pause(&mut w, ends, |w| match silent {
                    true => w.silence(n, card, true),
                    false => w.plug(n, card, false),
                });
                let max = if silent { 700 * MS } else { 450 * MS };
                assert!(pause < max, "{pause:?} {seed} {nats:?} {lost} {card} {silent}");
                w.run(30 * SECOND);
                assert_eq!(w.ways(ends[lost]), [format!("eth{}", 1 - card)]);
                match silent {
                    true => w.silence(n, card, false),
                    false => w.plug(n, card, true),
                }
                w.run(20 * SECOND);
                assert_eq!(w.ways(ends[lost]), ["eth0", "eth1"], "{silent}");
                assert_eq!(w.relay.handshakes, 2);
            }
        }
    }
}

#[test]
fn copies_over_another_interface_replace_what_is_lost() {
    let policy = Policy::new().line("x", Line::any()).tiers([Tier::duplicate(["x"])]);
    for seed in 0..5 {
        for (lost, card, silent) in (0..8).map(|i| (i & 1, i >> 1 & 1, i & 4 > 0)) {
            let (mut w, ends) = World::relayed(seed, [&[None; 2], &[None; 2]], WAYS);
            let (a, b) = (ends[0], ends[1]);
            w.nodes[a.0].set_policy(&policy, w.now).unwrap();
            let mut received = BTreeSet::new();
            for i in 0..500u32 {
                if i == 100 {
                    match silent {
                        true => w.silence(ends[lost].0, card, true),
                        false => w.plug(ends[lost].0, card, false),
                    }
                }
                let data = [&i.to_be_bytes()[..], &[0; 200]].concat();
                assert!(w.nodes[a.0].with(a.1, |c| c.send_datagram(&data)).unwrap().unwrap());
                if i == 90 {
                    let t = w.nodes[a.0].traffic(a.1, w.now).unwrap().remove(0);
                    assert_eq!(t.protection, Some(Protection::Interface));
                }
                w.run(10 * MS);
                let next = |w: &mut World| {
                    w.nodes[b.0].with(b.1, |c| c.recv_datagram(Waker::noop())).unwrap().ok()
                };
                while let Some(d) = next(&mut w) {
                    received.insert(u32::from_be_bytes(d[..4].try_into().unwrap()));
                }
            }
            let missing: Vec<_> = (0..490).filter(|i| !received.contains(i)).collect();
            assert!(missing.is_empty(), "{missing:?} {seed} {lost} {card} {silent}");
        }
    }
}

#[test]
fn policies_can_choose_the_interface_to_a_relay() {
    let (mut w, ends) = World::relayed(5, [&[None; 2], &[None; 2]], WAYS);
    let (n, id) = ends[0];
    for card in ["eth1", "eth0"] {
        let line = Line::through(w.relay.key.node_id()).interface(card);
        let policy = Policy::new().line("x", line).tiers([Tier::fastest(["x"])]);
        w.nodes[n].set_policy(&policy, w.now).unwrap();
        let sent = |w: &World, own: bool| -> u64 {
            let mut all = w.nodes[n].paths(id);
            all.retain(|p| (p.interface.as_deref() == Some(card)) == own);
            all.iter().map(|p| p.sent_packets).sum()
        };
        let before = [true, false].map(|own| sent(&w, own));
        w.transfer(ends[0], ends[1], 2 << 20, |_, _| {});
        let after = [true, false].map(|own| sent(&w, own));
        assert!(after[0] - before[0] > 1500 && after[1] - before[1] < 100, "{before:?} {after:?}");
    }
}

/// The relay forgets everything, and the node may have moved in the meantime.
#[test]
fn ways_return_after_the_relay_restarts() {
    let (mut w, ends) = World::relayed(6, [&[PORT; 2], &[PORT; 2]], WAYS);
    w.restart_relay();
    w.relay_up = false;
    w.run(20 * SECOND);
    w.relay_up = true;
    w.run(65 * SECOND);
    for end in ends {
        assert_eq!(w.ways(end), ["eth0", "eth1"]);
    }
    w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
}

/// Without any policy.
#[test]
fn nodes_keep_to_the_limit_of_the_relay_on_all_ways_together() {
    for features in [&[], WAYS] {
        let mut w = World::new(0, 7);
        w.relay = FakeRelay::with_features(w.relay.key.clone(), features);
        w.relay.limit = Some(control::Limit { rate: 1_000_000, is_shared: true });
        let nodes = [w.add_with_cards(&[None; 2]), w.add_with_cards(&[None; 2])];
        let ends = connected(&mut w, nodes[0], nodes[1]);
        w.run(4 * SECOND);
        assert_eq!(w.ways(ends[0]).len(), 1 + features.len());
        let start = w.now;
        w.transfer(ends[0], ends[1], 8 << 20, |_, _| {});
        let time = (w.now - start).as_secs_f64();
        assert!((8.0..9.5).contains(&time), "{time} {features:?}");
    }
}

/// The second interfaces appear later, so there is no reason to try all combinations.
#[test]
fn one_interface_can_fail_on_each_side() {
    for seed in 0..10 {
        for (card, other) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let mut w = World::new(0, seed);
            let nodes = [w.add_with_cards(&[None; 2]), w.add_with_cards(&[None; 2])];
            nodes.iter().for_each(|n| w.plug(*n, 1, false));
            let ends = connected(&mut w, nodes[0], nodes[1]);
            w.run(60 * SECOND);
            nodes.iter().for_each(|n| w.plug(*n, 1, true));
            w.run(5 * SECOND);
            let pause = longest_pause(&mut w, ends, |w| {
                w.silence(nodes[0], card, true);
                w.silence(nodes[1], other, true);
            });
            assert!(pause < 450 * MS, "{pause:?} {seed} {card} {other}");
        }
    }
}
