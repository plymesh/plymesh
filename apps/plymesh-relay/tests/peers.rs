//! Several relays that pass on packets for each other, in a simulated network.

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::VecDeque;
use std::time::Duration;

use common::{NOW, key};
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Access, Document, FromRelay, Refusal, ToRelay};
use plymesh_proto::identity::NodeId;
use plymesh_proto::invite::{Invitation, InviteSecret};
use plymesh_proto::membership::NetworkKey;
use plymesh_proto::peering::{self, Message};
use plymesh_proto::{Forwarded, RelayAddress, RelayTag, Relayed};
use plymesh_relay::core::{Group, PeerSettings};
use world::{BETWEEN_RELAYS, Hostile, MS, SECOND, World, assert_near, group, list, network, rates};

// Who can reach whom

#[test]
fn nodes_at_two_relays_reach_each_other() {
    for both in [false, true] {
        let n = network();
        let mut w = World::pair(&[&n], &[group(&n)], both);
        let (a, b) = (w.member(0, &n), w.member(1, &n));
        w.assert_connected(a, b);
        // Even without having asked, since the address says which relay it is.
        let c = w.member(1, &n);
        assert!(w.passes(a, c) && w.passes(b, c) && !w.passes(a, a));
        assert_eq!(w.find(a, key().node_id()), None);
        let usage = w.relays[1].core.peers()[0].clone();
        assert!(usage.usage.sent.packets > 0 && usage.usage.received.packets > 0);
        assert_eq!(usage.round_trip_time, Some(2 * BETWEEN_RELAYS));
    }
}

#[test]
fn only_groups_that_both_share_are_connected() {
    let [n, m, one_sided] = [(); 3].map(|()| network());
    let mut w = World::new(2, &[&n, &m, &one_sided]);
    w.join(0, 1, &[group(&n), group(&m)], false);
    w.relays[0].settings.peers[0].groups.push(group(&one_sided));
    w.relays[0].settings.peers[0].groups.push(Group::Access);
    w.restart(0);
    w.wait(SECOND);
    let ends = |w: &mut World, n: &NetworkKey| (w.member(0, n), w.member(1, n));
    let ((a, b), (c, d)) = (ends(&mut w, &n), ends(&mut w, &m));
    w.assert_connected(a, b);
    w.assert_connected(c, d);
    // Knowing the address does not help.
    assert_eq!(w.find(a, w.id(d.0)), None);
    assert!(!w.passes(a, d) && !w.passes(d, a) && !w.passes(c, b));

    let (e, f) = ends(&mut w, &one_sided);
    assert_eq!((w.find(e, w.id(f.0)), w.find(f, w.id(e.0))), (None, None));
    assert!(!w.passes(e, f) && !w.passes(f, e));
    let (g, h) = (w.with_token(0), w.with_token(1));
    assert_eq!((w.find(g, w.id(h.0)), w.find(h, w.id(g.0))), (None, None));
    assert!(!w.passes(g, h) && !w.passes(h, g) && !w.passes(g, b));
}

#[test]
fn invited_nodes_reach_nobody_at_other_relays() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], true);
    let (admin, far) = (w.member(0, &n), w.member(1, &n));
    let pass = InviteSecret::generate().unwrap().pass();
    let signed = n.invite(&Invitation::new(&pass, w.id(admin.0), NOW + 3600)).unwrap();
    let now = w.now;
    w.node(admin.0).upload(Document::Invitation, &signed, now);
    w.wait(SECOND);
    let i = w.connect_as(key(), 0);
    let now = w.now;
    let request = w.node(i).register(Access::Invited(pass), now);
    w.wait(SECOND);
    let new = (i, w.node(i).registered(request).expect("not registered"));
    assert!(w.passes(new, admin) && w.passes(admin, new));
    assert!(!w.passes(new, far) && !w.passes(far, new));
    assert_eq!((w.find(new, w.id(far.0)), w.find(far, w.id(new.0))), (None, None));
}

#[test]
fn nodes_with_tokens_are_connected_if_both_want_that() {
    let mut w = World::pair(&[], &[Group::Access], false);
    let (a, b) = (w.with_token(0), w.with_token(1));
    w.assert_connected(a, b);
}

#[test]
fn packets_never_pass_more_than_two_relays() {
    let n = network();
    let mut w = World::new(3, &[&n]);
    for (a, b) in [(0, 1), (1, 2), (0, 2)] {
        w.join(a, b, &[group(&n)], true);
    }
    w.wait(2 * SECOND);
    let nodes: Vec<_> = (0..3).map(|i| w.member(i, &n)).collect();
    w.between.clear();
    for (a, b) in [(0, 1), (1, 2), (0, 2)] {
        w.assert_connected(nodes[a], nodes[b]);
    }
    // One hop for each packet.
    assert_eq!(w.forwarded(), 6);
    // Nobody answers for others, so there is no detour.
    w.set_cut(0, 1, true);
    w.wait(20 * SECOND);
    assert!(!w.is_joined(0, 1) && w.is_joined(0, 2) && w.is_joined(1, 2));
    assert_eq!(w.find(nodes[0], w.id(1)), None);
    assert!(!w.passes(nodes[0], nodes[1]) && w.passes(nodes[0], nodes[2]));
}

// Connections between relays

#[test]
fn relays_that_do_not_list_each_other_are_not_connected() {
    let n = network();
    // Only one of them lists the other.
    let mut w = World::new(2, &[&n]);
    let peer = w.peer(1, true, &[group(&n)]);
    w.relays[0].settings.peers.push(peer);
    w.restart(0);
    w.wait(30 * SECOND);
    assert!(!w.is_joined(0, 1));
    // Another relay is there than the one that is listed.
    let mut w = World::new(2, &[&n]);
    w.join(0, 1, &[group(&n)], true);
    w.relays[0].settings.peers[0].node = key().node_id();
    w.restart(0);
    w.wait(30 * SECOND);
    assert!(!w.is_joined(0, 1) && !w.is_joined(1, 0));
}

#[test]
fn it_works_without_udp_and_returns_to_it() {
    let n = network();
    let mut w = World::new(2, &[&n]);
    w.without_udp = true;
    w.join(0, 1, &[group(&n)], false);
    w.wait(3 * SECOND);
    let udp =
        |w: &World| [0, 1].map(|i| w.relays[i].core.peers()[0].clone().remote.map(|r| r.is_udp()));
    assert_eq!(udp(&w), [Some(false); 2]);
    let (a, b) = (w.member(0, &n), w.member(1, &n));
    w.assert_connected(a, b);
    w.wait(200 * SECOND);
    assert_eq!(udp(&w), [Some(false); 2]);
    w.without_udp = false;
    // Without an interruption.
    let (mut sent, start) = (0, w.now);
    let (a, b) = (w.member(0, &n), w.member(1, &n));
    while udp(&w) != [Some(true); 2] {
        assert!(w.now < start + 700 * SECOND);
        w.node(a.0).relay(a.1, b.1, b"x");
        sent += 1;
        if sent % 100 == 0 {
            // Stay connected.
            for i in [a.0, b.0] {
                let now = w.now;
                w.node(i).send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
            }
        }
        w.wait(100 * MS);
    }
    w.wait(SECOND);
    assert_eq!(w.node(b.0).relayed.len(), sent);
}

#[test]
fn interruptions_and_restarts_are_overcome() {
    let n = network();
    for both in [false, true] {
        let mut w = World::pair(&[&n], &[group(&n)], both);
        w.set_cut(0, 1, true);
        w.wait(30 * SECOND);
        assert!(!w.is_joined(0, 1) && !w.is_joined(1, 0));
        w.set_cut(0, 1, false);
        w.wait(16 * SECOND);
        let (a, b) = (w.member(0, &n), w.member(1, &n));
        w.assert_connected(a, b);
        // A short one does not even matter.
        w.set_cut(0, 1, true);
        w.wait(2 * SECOND);
        w.set_cut(0, 1, false);
        assert!(w.passes(a, b) && w.passes(b, a));
        for i in [0, 1] {
            w.restart(i);
            // The other one hears about it with the next packet or ping.
            w.wait(6 * SECOND);
            assert!(w.is_joined(0, 1) && w.is_joined(1, 0), "{both} {i}");
            let (a, b) = (w.member(0, &n), w.member(1, &n));
            w.assert_connected(a, b);
        }
    }
}

#[test]
fn a_relay_that_stops_says_so() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], false);
    let (a, b) = (w.member(0, &n), w.member(1, &n));
    assert_eq!(w.find(a, w.id(b.0)), Some(b.1));
    let now = w.now;
    w.relays[1].core.shut_down(now);
    w.wait(50 * MS);
    assert!(!w.is_joined(0, 1));
    // Although it has just been found.
    assert_eq!(w.find(a, w.id(b.0)), None);
}

#[test]
fn sessions_are_renewed_before_they_end() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], true);
    let mut wait = |time: Duration, count: usize| {
        for _ in 0..count {
            w.between.clear();
            w.wait(time);
            assert!(w.is_joined(0, 1) && w.is_joined(1, 0));
        }
    };
    wait(60 * SECOND, 24 * 60 - 1);
    // The first one would end now.
    wait(20 * MS, 6000);
    wait(60 * SECOND, 60);
}

// Finding nodes

#[test]
fn an_unknown_node_costs_little() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], false);
    let a = w.member(0, &n);
    let lookups = |w: &World| w.between.iter().filter(|(from, ..)| *from == 0).count();
    let missing = key().node_id();
    w.between.clear();
    let start = w.now;
    for _ in 0..100 {
        w.ask(a, missing);
        w.wait(20 * MS);
    }
    // Two seconds, during which a result was used for one second.
    assert!(lookups(&w) <= 6, "{}", lookups(&w));
    // Different ones are limited.
    w.between.clear();
    for i in 0..600u32 {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&i.to_be_bytes());
        w.ask(a, NodeId::from_bytes(id));
        w.wait(10 * MS);
    }
    let time = (w.now - start).as_secs() as usize;
    assert!(lookups(&w) <= 100 + 20 * time + 20, "{}", lookups(&w));
    // Everyone else can still find nodes.
    let (b, c) = (w.member(0, &n), w.member(1, &n));
    assert_eq!(w.find(b, w.id(c.0)), Some(c.1));
}

#[test]
fn lost_questions_are_repeated_and_silence_is_an_answer() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], false);
    let (a, b) = (w.member(0, &n), w.member(1, &n));
    w.set_cut(0, 1, true);
    let request = w.ask(a, w.id(b.0));
    w.wait(500 * MS);
    w.set_cut(0, 1, false);
    assert_eq!(w.node(a.0).answer(request), None);
    w.wait(250 * MS);
    let found = Some(FromRelay::Found { request, address: Some(b.1) });
    assert_eq!(w.node(a.0).answer(request).cloned(), found);
    // The result is still known.
    w.set_cut(0, 1, true);
    let request = w.ask(a, w.id(b.0));
    w.wait(20 * MS);
    let found = Some(FromRelay::Found { request, address: Some(b.1) });
    assert_eq!(w.node(a.0).answer(request).cloned(), found);
    let request = w.ask(a, key().node_id());
    w.wait(1100 * MS);
    let missing = Some(FromRelay::Found { request, address: None });
    assert_eq!(w.node(a.0).answer(request).cloned(), missing);
    // Once the other relay is lost, there is no reason to wait.
    w.wait(15 * SECOND);
    let request = w.ask(a, w.id(b.0));
    w.wait(20 * MS);
    let missing = Some(FromRelay::Found { request, address: None });
    assert_eq!(w.node(a.0).answer(request).cloned(), missing);
}

#[test]
fn a_node_that_is_here_is_not_looked_for_elsewhere() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], false);
    let shared = key();
    let there = w.connect_as(shared.clone(), 1);
    w.admit(there, &n).unwrap();
    let here = w.connect_as(shared, 0);
    let address = w.admit(here, &n).unwrap();
    let a = w.member(0, &n);
    assert_eq!(w.find(a, w.id(here)), Some(address));
}

// Revocation

#[test]
fn revoked_nodes_are_removed_from_all_relays() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], false);
    let (a, b, c) = (w.member(0, &n), w.member(1, &n), w.member(1, &n));
    let other = w.member(0, &n);
    w.assert_connected(a, b);
    // From either side, no matter who has connected.
    w.revoke(a.0, &list(&n, 1, &[w.id(b.0)]));
    let removed = FromRelay::Removed { address: b.1, reason: Refusal::Revoked };
    assert!(w.node(b.0).messages.contains(&removed));
    assert!(!w.passes(a, b) && !w.passes(b, a) && w.passes(a, c));
    assert_eq!(w.find(c, w.id(b.0)), None);
    w.revoke(c.0, &list(&n, 2, &[w.id(b.0), w.id(other.0)]));
    let removed = FromRelay::Removed { address: other.1, reason: Refusal::Revoked };
    assert!(w.node(other.0).messages.contains(&removed));
    assert_eq!(w.admit(other.0, &n), Err(Refusal::Revoked));
    assert_eq!(w.relays[0].lists, w.relays[1].lists);
    // A list with several parts, while packets get lost.
    w.loss = 20;
    let many = (0..1000u32).map(|i| {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&i.to_be_bytes());
        NodeId::from_bytes(id)
    });
    let many = list(&n, 3, &many.collect::<Vec<_>>());
    w.revoke(a.0, &many);
    w.wait(20 * SECOND);
    assert_eq!(w.relays[1].lists[&n.id().to_string()], many);
}

#[test]
fn a_list_is_passed_on_after_an_interruption() {
    let n = network();
    let mut w = World::pair(&[&n], &[group(&n)], false);
    let revoked = key();
    let b = w.connect_as(revoked.clone(), 1);
    w.admit(b, &n).unwrap();
    w.set_cut(0, 1, true);
    w.wait(30 * SECOND);
    let (a, _) = w.member(0, &n);
    w.revoke(a, &list(&n, 5, &[revoked.node_id()]));
    w.set_cut(0, 1, false);
    w.wait(16 * SECOND);
    let b = w.connect_as(revoked.clone(), 1);
    assert_eq!(w.admit(b, &n), Err(Refusal::Revoked));
    // Never back to an older one.
    let (c, _) = w.member(1, &n);
    w.revoke(c, &list(&n, 4, &[]));
    w.wait(SECOND);
    for relay in [0, 1] {
        let b = w.connect_as(revoked.clone(), relay);
        assert_eq!(w.admit(b, &n), Err(Refusal::Revoked));
    }
}

// Limits

#[test]
fn the_connection_has_a_limit_of_its_own() {
    // Whoever has the lower limit decides, no matter who sends.
    for (first, second) in [(500_000, 0), (0, 500_000), (500_000, 500_000), (1_000_000, 500_000)] {
        let n = network();
        let mut w = World::new(2, &[&n]);
        w.join(0, 1, &[group(&n)], false);
        w.relays[0].settings.peers[0].rate = first;
        w.relays[1].settings.peers[0].rate = second;
        (0..2).for_each(|i| w.restart(i));
        w.wait(SECOND);
        let (a, b) = (w.member(0, &n), w.member(1, &n));
        let (c, d) = (w.member(0, &n), w.member(0, &n));
        // Others at the same relay do not notice.
        let rates = rates(&mut w, &[(a, b), (c, d)]);
        assert_near(rates[0], 500_000.0);
        assert_near(rates[1], 2500.0 * 1017.0);
        let usage = w.relays[0].core.usage();
        let (.., usage) = usage.iter().find(|(g, ..)| *g == group(&n)).unwrap();
        assert_eq!(usage.over_limit[3].packets > 0, first != 0);
        assert_eq!(usage.over_limit[..3], [Default::default(); 3]);
    }
}

#[test]
fn the_other_limits_count_where_they_are_set() {
    let n = network();
    let mut w = World::new(2, &[&n]);
    w.join(0, 1, &[group(&n)], false);
    // The node is only limited by its own relay.
    w.relays[0].settings.node_rate = 1_000_000;
    w.relays[1].settings.node_rate = 250_000;
    (0..2).for_each(|i| w.restart(i));
    w.wait(SECOND);
    let (a, b) = (w.member(0, &n), w.member(1, &n));
    assert_near(rates(&mut w, &[(a, b)])[0], 1_000_000.0);
    // Each network and relay counts everything that passes through.
    w.relays[1].settings.networks.get_mut(&n.id()).unwrap().rate = 500_000;
    w.restart(1);
    w.wait(6 * SECOND);
    let b = w.member(1, &n);
    assert_near(rates(&mut w, &[(a, b)])[0], 500_000.0);
}

// Hostile relays

/// A relay with a network, and a hostile one that shares it.
fn with_hostile(n: &NetworkKey, other: &NetworkKey) -> (World, Hostile) {
    let mut w = World::new(1, &[n, other]);
    let key = key();
    w.relays[0].settings.peers.push(PeerSettings {
        name: "bad".into(),
        node: key.node_id(),
        hosts: Vec::new(),
        groups: vec![group(n)],
        rate: 0,
    });
    w.restart(0);
    let (id, now) = (w.relays[0].key.node_id(), w.now);
    let bad = Hostile::connect(&mut w.relays[0].core, id, key, peering::PROTOCOL, now);
    assert!(bad.session.is_some());
    (w, bad)
}

#[test]
fn strangers_are_no_relays() {
    let n = network();
    let (mut w, _) = with_hostile(&n, &network());
    let (id, now) = (w.relays[0].key.node_id(), w.now);
    let stranger = Hostile::connect(&mut w.relays[0].core, id, key(), peering::PROTOCOL, now);
    assert!(stranger.session.is_none());
    // A relay that is known can also be a node, but then it has no rights as a relay.
    let known = key();
    w.relays[0].settings.peers[0].node = known.node_id();
    w.restart(0);
    let protocol = plymesh_proto::control::RELAY_PROTOCOL;
    let mut node = Hostile::connect(&mut w.relays[0].core, id, known, protocol, now);
    assert!(node.session.is_some());
    let a = w.member(0, &n);
    let now = w.now;
    let question = Message::Lookup { request: 1, group: group(&n), node: w.id(a.0) };
    node.tell(&mut w.relays[0].core, &question, now);
    assert_eq!(node.received, []);
    assert_eq!(w.relays[0].core.peers()[0].clone().remote, None);
}

#[test]
fn a_hostile_relay_only_speaks_for_itself() {
    let (n, other) = (network(), network());
    let (mut w, mut bad) = with_hostile(&n, &other);
    let (a, b, c) = (w.member(0, &n), w.member(0, &n), w.member(0, &other));
    let (now, id) = (w.now, w.id(a.0));
    let own = bad.key.relay_address(n.id().as_bytes(), &id);
    let elsewhere = key().relay_address(n.id().as_bytes(), &id);
    let packet = |route: usize, group: Group, to: RelayAddress, source: RelayAddress| {
        let route = vec![RelayTag::from(&bad.key.node_id()); route];
        let inner = Relayed { destination: to, source, packet: b"x" };
        Forwarded { route, group: group.tag(), inner }.encode().unwrap()
    };
    let packets = [
        (true, packet(0, group(&n), a.1, own)),
        // It comes from an address of this relay, or of a third one.
        (false, packet(0, group(&n), a.1, b.1)),
        (false, packet(0, group(&n), a.1, elsewhere)),
        // The node belongs to another group, which is not shared.
        (false, packet(0, group(&n), c.1, own)),
        (false, packet(0, group(&other), c.1, own)),
        (false, packet(0, group(&other), a.1, own)),
        // It would have to go to a third relay, or back.
        (false, packet(1, group(&n), a.1, own)),
        (false, packet(0, group(&n), elsewhere, own)),
        (false, packet(0, group(&n), own, own)),
    ];
    for (i, (expected, packet)) in packets.iter().enumerate() {
        bad.raw.clear();
        bad.exchange(&mut w.relays[0].core, packet, now);
        let arrived = bad.raw.iter().any(|p| Relayed::decode(p).is_ok());
        assert_eq!(arrived, *expected, "{i}");
    }
    // The same from another address.
    let core = &mut w.relays[0].core;
    core.receive(Remote::Udp(([10, 9, 0, 2], 443).into()), &packets[0].1, now, NOW);
    assert_eq!(core.poll(now, NOW), None);

    // Questions about groups that are not shared.
    for (group, node) in [(group(&other), w.id(c.0)), (Group::Access, w.id(c.0))] {
        bad.received.clear();
        let question = Message::Lookup { request: 1, group, node };
        bad.tell(&mut w.relays[0].core, &question, now);
        bad.tell(&mut w.relays[0].core, &Message::Ask { group }, now);
        assert_eq!(bad.received, [Message::Refuses { group }, Message::Refuses { group }]);
    }
    // A revocation list that is not signed by the network.
    let false_list = list(&other, 9, &[id]);
    for part in Message::list(n.id(), 9, &false_list).unwrap() {
        bad.tell(&mut w.relays[0].core, &part, now);
    }
    assert!(w.passes(b, a));

    // It claims to have a node at an address of somebody else.
    for claimed in [b.1, elsewhere] {
        let wanted = key().node_id();
        let request = w.ask(a, wanted);
        let (packet, now) = (w.node(a.0).poll(now), w.now);
        bad.received.clear();
        let core = &mut w.relays[0].core;
        core.receive(Remote::Udp(([10, 2, 0, 0], 4000).into()), &packet[0], now, NOW);
        bad.exchange(core, &[], now);
        let number = bad.received.iter().find_map(|m| match m {
            Message::Lookup { request, node, .. } if *node == wanted => Some(*request),
            _ => None,
        });
        let answer = Message::Found { request: number.unwrap(), address: Some(claimed) };
        bad.raw.clear();
        bad.tell(core, &answer, now);
        let answers = std::mem::take(&mut bad.raw);
        answers.iter().for_each(|p| w.node(a.0).receive(p, now));
        let missing = Some(FromRelay::Found { request, address: None });
        assert_eq!(w.node(a.0).answer(request).cloned(), missing);
    }
}

#[test]
fn a_hostile_relay_cannot_ask_without_end() {
    let n = network();
    let (mut w, mut bad) = with_hostile(&n, &network());
    let (a, now) = (w.member(0, &n), w.now);
    for request in 0..20_000 {
        let question = Message::Lookup { request, group: group(&n), node: w.id(a.0) };
        bad.tell(&mut w.relays[0].core, &question, now);
    }
    let answers = bad.received.iter().filter(|m| matches!(m, Message::Found { .. })).count();
    assert!(answers <= 4000, "{answers}");
    let b = w.member(0, &n);
    assert!(w.passes(a, b));
}

// Everything at once

#[test]
fn it_always_recovers() {
    let seeds = std::env::var("SEEDS").map_or(40, |s| s.parse().unwrap());
    for seed in 0..seeds {
        let n = network();
        let mut w = World::new(3, &[&n]);
        w.random = seed;
        for (a, b) in [(0, 1), (1, 2), (0, 2)] {
            let both = w.chance(50);
            w.join(a, b, &[group(&n)], both);
        }
        for _ in 0..30 {
            let relay = w.random as usize % 3;
            let other = (relay + 1) % 3;
            match w.random >> 40 & 7 {
                0 => w.restart(relay),
                1 | 2 => w.set_cut(relay, other, true),
                3 | 4 => w.set_cut(relay, other, false),
                5 => w.without_udp = !w.without_udp,
                6 => w.without_tcp = !w.without_tcp,
                _ => w.loss = 30 - w.loss,
            }
            w.chance(0);
            let time = (w.random >> 35) % 8000 * MS.as_millis() as u64;
            w.wait(Duration::from_millis(time));
        }
        (w.without_udp, w.without_tcp, w.loss) = (false, false, 0);
        w.cut.clear();
        w.wait(40 * SECOND);
        let nodes: Vec<_> = (0..3).map(|i| w.member(i, &n)).collect();
        for (a, b) in [(0, 1), (1, 2), (0, 2)] {
            assert!(w.is_joined(a, b) && w.is_joined(b, a), "seed {seed}");
            w.assert_connected(nodes[a], nodes[b]);
        }
        // Nothing piles up.
        let queue: VecDeque<_> = w.flying.values().collect();
        assert!(queue.len() < 100);
    }
}
