//! Several relays that pass on packets for each other as a controller tells them, in a
//! simulated network.

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use common::key;
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::membership::NetworkKey;
use plymesh_proto::mesh::{LinkReport, Plan, Quality, plan_id};
use plymesh_proto::peering::{self, Message};
use plymesh_proto::{Forwarded, RelayTag, Relayed, Time};
use plymesh_relay::core::{
    ControllerSettings, Group, MeshLink, MeshRelay, MeshSettings, PeerSettings,
};
use world::{At, Hostile, MS, SECOND, World, assert_near, group, network, rates, sorted};

/// Relays that all belong to one mesh, except for the controller if it is the last one.
struct Mesh {
    w: World,
    members: usize,
    controller: usize,
    sent: u64,
}

impl Mesh {
    /// The first `members` of all relays share `networks`.
    fn new(members: usize, controller: usize, networks: &[&NetworkKey]) -> Self {
        let w = World::new(members.max(controller + 1), networks);
        let mut m = Self { w, members, controller, sent: 0 };
        let relays = (0..members).map(|i| m.relay(i)).collect();
        let settings = ControllerSettings { relays, links: Vec::new() };
        m.w.relays[controller].settings.controller = Some(settings);
        let address = (m.id(controller), vec![format!("r{controller}:443")]);
        for (i, r) in m.w.relays[..members].iter_mut().enumerate() {
            r.settings.mesh = Some(MeshSettings {
                controller: (i != controller).then(|| address.clone()),
                groups: networks.iter().map(|n| group(n)).collect(),
            });
        }
        m
    }

    /// Starts all relays and waits until they know the way.
    fn start(mut self) -> Self {
        (0..self.w.relays.len()).for_each(|i| self.w.restart(i));
        self.w.wait(30 * SECOND);
        self
    }

    fn id(&self, relay: usize) -> NodeId {
        self.w.relays[relay].key.node_id()
    }

    fn tag(&self, relay: usize) -> RelayTag {
        (&self.id(relay)).into()
    }

    fn relay(&self, i: usize) -> MeshRelay {
        let (name, hosts) = (format!("r{i}"), vec![format!("r{i}:443")]);
        MeshRelay { name, node: self.id(i), hosts, transit_rate: 0 }
    }

    fn controlled(&mut self) -> &mut ControllerSettings {
        self.w.relays[self.controller].settings.controller.as_mut().unwrap()
    }

    /// Only these are connected.
    fn link(&mut self, all: &[(usize, usize)]) {
        let link = |between: &(usize, usize)| MeshLink { between: *between, rate: 0, cost: 0 };
        self.controlled().links = all.iter().map(link).collect();
    }

    fn delay(&mut self, a: usize, b: usize, ms: u32) {
        self.w.delays.insert(sorted(a, b), ms * MS);
    }

    /// The relays between two others according to the first one, if packets get there.
    fn way(&self, from: usize, to: usize) -> Option<Vec<String>> {
        let peers = self.w.relays[from].core.peers();
        let peer = peers.iter().find(|p| p.name == format!("r{to}"))?;
        let between = peer.between.as_ref().filter(|_| peer.is_up)?;
        Some(between.iter().map(|name| (*name).to_owned()).collect())
    }

    /// Sends a packet, which can be recognized by the returned number.
    fn send(&mut self, from: At, to: At) -> u64 {
        self.sent += 1;
        let number = self.sent;
        self.w.node(from.0).relay(from.1, to.1, &number.to_be_bytes());
        number
    }

    fn has(&self, node: At, number: u64) -> bool {
        self.w.nodes[node.0].client.relayed.iter().any(|(_, p)| *p == number.to_be_bytes())
    }

    /// The relays that a packet has passed.
    fn path(&self, number: u64) -> Vec<usize> {
        let is_same =
            |p: &[u8]| Forwarded::decode(p).is_ok_and(|f| f.inner.packet == number.to_be_bytes());
        let hops: Vec<_> = self.w.between.iter().filter(|(.., p)| is_same(p)).collect();
        for (a, b) in hops.iter().zip(hops.iter().skip(1)) {
            assert_eq!(a.1, b.0);
        }
        hops.first().map(|h| h.0).into_iter().chain(hops.iter().map(|h| h.1)).collect()
    }

    /// The relays that a packet passes between two nodes, which has to arrive.
    fn trace(&mut self, from: At, to: At) -> Vec<usize> {
        self.w.between.clear();
        let number = self.send(from, to);
        self.w.wait(SECOND);
        assert!(self.has(to, number));
        self.path(number)
    }

    /// Exchanges packets every 20 ms, and returns the longest time without any.
    fn longest_gap(&mut self, from: At, to: At, time: Duration) -> Duration {
        let (end, mut last, mut gap) = (self.w.now + time, self.w.now, Duration::ZERO);
        while self.w.now < end {
            self.w.node(to.0).relayed.clear();
            if self.send(from, to).is_multiple_of(500) {
                self.w.keep_alive();
            }
            self.w.wait(20 * MS);
            if !self.w.nodes[to.0].client.relayed.is_empty() {
                last = self.w.now;
            }
            gap = gap.max(self.w.now - last);
        }
        gap
    }

    fn members(&mut self, network: &NetworkKey) -> Vec<At> {
        (0..self.members).map(|i| self.w.member(i, network)).collect()
    }

    fn assert_all_connected(&mut self, nodes: &[At]) {
        for (i, a) in nodes.iter().enumerate() {
            for b in &nodes[i + 1..] {
                self.w.assert_connected(*a, *b);
            }
        }
    }
}

// Who can reach whom

#[test]
fn everyone_reaches_everyone() {
    // The controller may be one of them or stand aside.
    for controller in [0, 2, 4] {
        let (n, other) = (network(), network());
        let mut m = Mesh::new(4, controller, &[&n, &other]);
        // One of them does not have the other network.
        m.w.relays[3].settings.networks.remove(&other.id());
        m.w.relays[3].settings.mesh.as_mut().unwrap().groups.pop();
        let mut m = m.start();
        let nodes = m.members(&n);
        m.assert_all_connected(&nodes);
        let others: Vec<_> = (0..3).map(|i| m.w.member(i, &other)).collect();
        m.assert_all_connected(&others);
        assert_eq!(m.w.find(nodes[0], m.w.id(others[1].0)), None);
        assert!(!m.w.passes(nodes[0], others[1]) && !m.w.passes(others[1], nodes[0]));
        for (a, b) in [(0, 1), (1, 3), (3, 2)] {
            assert_eq!(m.trace(nodes[a], nodes[b]), [a, b]);
        }
        if controller == 4 {
            assert_eq!(m.w.relays[4].core.transit(), None);
            assert!(m.w.relays[4].core.peers().iter().all(|p| p.usage == Default::default()));
        }
    }
}

#[test]
fn nodes_with_tokens_are_connected_if_all_want_that() {
    let mut m = Mesh::new(3, 0, &[]);
    for r in &mut m.w.relays[..2] {
        r.settings.mesh.as_mut().unwrap().groups.push(Group::Access);
    }
    let mut m = m.start();
    let nodes: Vec<_> = (0..3).map(|i| m.w.with_token(i)).collect();
    m.w.assert_connected(nodes[0], nodes[1]);
    assert_eq!(m.w.find(nodes[0], m.w.id(nodes[2].0)), None);
    assert!(!m.w.passes(nodes[0], nodes[2]) && !m.w.passes(nodes[2], nodes[1]));
}

#[test]
fn lists_reach_relays_that_are_far_away() {
    let n = network();
    let mut m = Mesh::new(4, 0, &[&n]);
    m.link(&[(0, 1), (1, 2), (2, 3)]);
    let mut m = m.start();
    let nodes = m.members(&n);
    let revoked = world::list(&n, 1, &[m.w.id(nodes[3].0)]);
    m.w.revoke(nodes[0].0, &revoked);
    for r in &m.w.relays {
        assert_eq!(r.lists.values().next(), Some(&revoked));
    }
}

// Ways

#[test]
fn packets_take_the_fastest_way() {
    let n = network();
    let mut m = Mesh::new(4, 3, &[&n]);
    m.delay(0, 1, 100);
    m.delay(0, 2, 10);
    m.delay(1, 2, 15);
    m.delay(0, 3, 40);
    m.delay(1, 3, 40);
    let mut m = m.start();
    m.w.wait(40 * SECOND);
    let nodes = m.members(&n);
    assert_eq!(m.trace(nodes[0], nodes[1]), [0, 2, 1]);
    assert_eq!(m.trace(nodes[1], nodes[0]), [1, 2, 0]);
    assert_eq!(m.trace(nodes[0], nodes[2]), [0, 2]);
    let peers = m.w.relays[0].core.peers();
    let r1 = peers.iter().find(|p| p.name == "r1").unwrap();
    assert_eq!((r1.round_trip_time, r1.between.as_deref()), (Some(50 * MS), Some(&["r2"][..])));
    // Of the largest packets, too.
    assert!(m.w.passes(nodes[0], nodes[1]));
    let transit = m.w.relays[2].core.transit().unwrap();
    assert_eq!(transit.passed.packets, 3);
    // No group of the relay in between is involved.
    let forwarded = |i: usize| {
        m.w.relays[i].core.usage().iter().find(|u| u.0 == group(&n)).unwrap().3.forwarded.packets
    };
    assert_eq!((forwarded(0), forwarded(2)), (4, 1));
}

#[test]
fn relays_without_a_connection_use_others() {
    let n = network();
    let mut m = Mesh::new(4, 0, &[&n]);
    m.link(&[(0, 1), (1, 2), (2, 3)]);
    let mut m = m.start();
    let nodes = m.members(&n);
    assert!(!m.w.is_joined(1, 3));
    // The controller is connected with everyone, but not for packets.
    assert!(m.w.is_joined(0, 3));
    assert_eq!(m.trace(nodes[0], nodes[3]), [0, 1, 2, 3]);
    assert_eq!(m.trace(nodes[3], nodes[1]), [3, 2, 1]);
    let request = m.w.ask(nodes[0], m.w.id(nodes[3].0));
    m.w.wait(200 * MS);
    assert!(m.w.node(nodes[0].0).answer(request).is_some());
    assert_eq!(m.w.find(nodes[3], m.w.id(nodes[0].0)), Some(nodes[0].1));
    m.w.delays.insert((0, 1), 5 * MS);
    m.w.wait(SECOND);
    assert!(m.w.passes(nodes[0], nodes[3]));
}

#[test]
fn another_way_is_used_within_a_second() {
    let n = network();
    for (controller, with_backup_through) in [(0, 2), (3, 2)] {
        let mut m = Mesh::new(4, controller, &[&n]);
        m.delay(0, 3, 60);
        m.delay(1, 3, 60);
        let mut m = m.start();
        let nodes = m.members(&n);
        let gap = m.longest_gap(nodes[0], nodes[1], 5 * SECOND);
        assert!(gap <= 60 * MS, "{gap:?}");
        assert_eq!(m.trace(nodes[0], nodes[1]), [0, 1]);
        m.w.set_cut(0, 1, true);
        let gap = m.longest_gap(nodes[0], nodes[1], 5 * SECOND);
        assert!((100 * MS..=SECOND).contains(&gap), "{gap:?}");
        assert_eq!(m.trace(nodes[0], nodes[1]), [0, with_backup_through, 1]);
        // The controller has found yet another one in the meantime.
        m.longest_gap(nodes[0], nodes[1], 15 * SECOND);
        if controller != 2 {
            m.w.relays[2].is_stopped = true;
            let gap = m.longest_gap(nodes[0], nodes[1], 5 * SECOND);
            assert!((100 * MS..=SECOND).contains(&gap), "{gap:?}");
            assert_eq!(m.trace(nodes[0], nodes[1]), [0, 3, 1]);
            m.w.restart(2);
            m.longest_gap(nodes[0], nodes[1], 60 * SECOND);
            assert_eq!(m.trace(nodes[0], nodes[1]), [0, 2, 1]);
            // It is even faster if a relay says that it stops.
            let now = m.w.now;
            m.w.relays[2].core.shut_down(now);
            let gap = m.longest_gap(nodes[0], nodes[1], 2 * SECOND);
            assert!(gap <= 150 * MS, "{gap:?}");
        }
        // Back without any loss.
        m.w.set_cut(0, 1, false);
        let gap = m.longest_gap(nodes[0], nodes[1], 90 * SECOND);
        assert!(gap <= 200 * MS, "{gap:?}");
        assert_eq!(m.trace(nodes[0], nodes[1]), [0, 1]);
    }
}

#[test]
fn small_changes_do_not_change_the_way() {
    let n = network();
    let mut m = Mesh::new(3, 0, &[&n]);
    // Direct it takes 21 instead of 22, including the time for one more relay.
    m.delay(0, 1, 20);
    m.delay(0, 2, 10);
    m.delay(1, 2, 10);
    let mut m = m.start();
    let ways = |m: &Mesh| [(0, 1), (1, 0), (0, 2), (1, 2)].map(|(a, b)| m.way(a, b).unwrap());
    let before = ways(&m);
    assert_eq!(before[0], [""; 0]);
    for _ in 0..600 {
        for (link, usual) in [((0, 1), 20), ((0, 2), 10), ((1, 2), 10)] {
            m.w.chance(0);
            let part = 90 + (m.w.random >> 35) as u32 % 21;
            m.w.delays.insert(link, usual * MS * part / 100);
        }
        m.w.wait(500 * MS);
        assert_eq!(ways(&m), before);
    }
}

#[test]
fn lossy_links_are_avoided() {
    let n = network();
    let mut m = Mesh::new(3, 0, &[&n]).start();
    assert_eq!(m.way(0, 1), Some(vec![]));
    m.w.losses.insert((0, 1), 10);
    m.w.wait(120 * SECOND);
    assert_eq!((m.way(0, 1), m.way(1, 0)), (Some(vec!["r2".into()]), Some(vec!["r2".into()])));
    m.w.losses.clear();
    m.w.wait(400 * SECOND);
    assert_eq!((m.way(0, 1), m.way(1, 0)), (Some(vec![]), Some(vec![])));
}

// The controller

#[test]
fn the_controller_is_only_needed_for_changes() {
    let n = network();
    for controller in [3, 4] {
        let mut m = Mesh::new(4, controller, &[&n]);
        // Then the way does not depend on it.
        m.delay(0, 3, 100);
        m.delay(1, 3, 100);
        m.delay(2, 3, 100);
        let mut m = m.start();
        let nodes = m.members(&n);
        m.assert_all_connected(&nodes[..3]);
        m.w.relays[controller].is_stopped = true;
        let gap = m.longest_gap(nodes[0], nodes[1], 60 * SECOND);
        assert!(gap <= 60 * MS, "{gap:?}");
        // New nodes, other ways and restarts still work.
        let nodes: Vec<_> = (0..3).map(|i| m.w.member(i, &n)).collect();
        m.assert_all_connected(&nodes);
        m.w.set_cut(0, 1, true);
        let gap = m.longest_gap(nodes[0], nodes[1], 5 * SECOND);
        assert!(gap <= SECOND, "{gap:?}");
        assert_eq!(m.trace(nodes[0], nodes[1]), [0, 2, 1]);
        m.w.set_cut(0, 1, false);
        for i in 0..3 {
            m.w.restart(i);
            m.w.wait(20 * SECOND);
            let nodes: Vec<_> = (0..3).map(|i| m.w.member(i, &n)).collect();
            m.assert_all_connected(&nodes);
        }
        // Once it is there again, nothing changes at first.
        let nodes: Vec<_> = (0..3).map(|i| m.w.member(i, &n)).collect();
        let ways = |m: &Mesh| {
            let all = (0..3).flat_map(|a| (0..3).map(move |b| (a, b)));
            all.map(|(a, b)| m.way(a, b)).collect::<Vec<_>>()
        };
        let before = ways(&m);
        m.w.restart(controller);
        let gap = m.longest_gap(nodes[0], nodes[1], 60 * SECOND);
        assert!(gap <= 60 * MS, "{gap:?}");
        assert_eq!(ways(&m), before);
    }
}

#[test]
fn a_saved_plan_is_only_used_for_the_same_controller() {
    let n = network();
    let mut m = Mesh::new(3, 0, &[&n]).start();
    m.w.relays[0].is_stopped = true;
    let r = &mut m.w.relays[1];
    assert!(r.plan.is_some());
    r.settings.mesh.as_mut().unwrap().controller.as_mut().unwrap().0 = key().node_id();
    m.w.restart(1);
    assert_eq!(m.w.relays[1].core.peers().len(), 1);
    let now = m.w.now;
    for damaged in [&[][..], &[1; 40]] {
        assert!(m.w.relays[1].core.restore_plan(damaged, now).is_err());
    }
}

#[test]
fn relays_can_be_added_and_removed() {
    let n = network();
    let mut m = Mesh::new(4, 0, &[&n]);
    let last = m.controlled().relays.pop().unwrap();
    let mut m = m.start();
    let nodes = m.members(&n);
    m.assert_all_connected(&nodes[..3]);
    assert_eq!(m.w.find(nodes[0], m.w.id(nodes[3].0)), None);
    assert!(!m.w.is_joined(3, 0) && m.w.relays[3].core.peers().len() == 1);

    // The other relays do not have to be restarted.
    let removed = m.controlled().relays.remove(2);
    m.controlled().relays.push(last);
    m.w.restart(0);
    // The controller waits for the new one, which has been refused until now and does not try
    // again at once.
    m.w.wait(11 * SECOND);
    assert!([0, 1].iter().all(|i| !m.w.is_joined(*i, 2) && !m.w.is_joined(2, *i)));
    m.w.wait(16 * SECOND);
    let nodes = m.members(&n);
    m.assert_all_connected(&[nodes[0], nodes[1], nodes[3]]);
    for i in [0, 1, 3] {
        assert!(!m.w.is_joined(i, 2) && m.way(i, 2).is_none());
        assert!(m.w.relays[i].core.peers().iter().all(|p| p.name != removed.name));
    }
    // It still believes to belong to them.
    assert!(!m.w.is_joined(2, 0) && !m.w.is_joined(2, 1));
    assert!(!m.w.passes(nodes[2], nodes[1]) && !m.w.passes(nodes[1], nodes[2]));
    assert_eq!(m.w.find(nodes[1], m.w.id(nodes[2].0)), None);
}

#[test]
fn connections_follow_the_plan() {
    let n = network();
    let mut m = Mesh::new(4, 0, &[&n]);
    // The controller has to be found, even if its own list does not tell where it is.
    m.controlled().relays[..2].iter_mut().for_each(|r| r.hosts.clear());
    let mut m = m.start();
    assert!(m.w.is_joined(1, 3) && m.w.is_joined(3, 1));
    let states = |m: &Mesh| m.w.relays[0].core.controller().unwrap().links(m.w.now);
    assert!(states(&m).iter().all(|l| l.is_up && l.quality.is_some_and(|q| q.loss == 0)));
    m.link(&[(0, 1), (1, 2), (0, 2), (2, 3)]);
    m.w.restart(0);
    m.w.wait(3 * SECOND);
    assert!(!m.w.is_joined(1, 3) && !m.w.is_joined(3, 1));
    assert_eq!(states(&m).len(), 4);
    // Everything is known at once.
    assert!(states(&m).iter().all(|l| l.is_up));
    let nodes = m.members(&n);
    m.assert_all_connected(&nodes);
    // Without anything on disk.
    m.w.relays[1].plan = None;
    m.w.restart(1);
    m.w.wait(SECOND);
    assert_eq!(m.w.relays[1].core.peers().len(), 3);
    // With a plan, but the controller has to be found.
    m.w.restart(1);
    m.w.wait(3 * SECOND);
    assert!(m.w.is_joined(1, 0) && m.w.is_joined(1, 2));
}

#[test]
fn large_plans_arrive_although_packets_get_lost() {
    let mut m = Mesh::new(3, 0, &[]);
    let hosts = vec![format!("{}:443", "x".repeat(400))];
    for i in 0..40 {
        let relay = MeshRelay {
            name: format!("x{i}"),
            node: key().node_id(),
            hosts: hosts.clone(),
            transit_rate: 0,
        };
        m.controlled().relays.push(relay);
    }
    // The others would only be in the way.
    let links = [(0, 1), (0, 2), (1, 2)].into_iter().chain((3..43).map(|i| (0, i)));
    m.link(&links.collect::<Vec<_>>());
    m.w.loss = 20;
    let m = m.start();
    let mut m = m;
    let start = m.w.now;
    for _ in 0..10 {
        m.w.relays[1].plan = None;
        m.w.restart(1);
        while m.w.relays[1].core.peers().len() != 42 {
            m.w.wait(100 * MS);
            assert!(m.w.now < start + 300 * SECOND);
        }
    }
}

// Limits

#[test]
fn passing_on_for_others_is_limited() {
    let n = network();
    // By the relay, all of its traffic, and each of the links.
    for limit in 0..4 {
        let mut m = Mesh::new(3, 0, &[&n]);
        m.link(&[(0, 1), (1, 2)]);
        match limit {
            0 => m.controlled().relays[1].transit_rate = 500_000,
            1 => m.w.relays[1].settings.total_rate = 500_000,
            i => m.controlled().links[i - 2].rate = 500_000,
        }
        let mut m = m.start();
        let nodes = m.members(&n);
        let measured = rates(&mut m.w, &[(nodes[0], nodes[2])]);
        assert_near(measured[0], 500_000.0);
        let transit = m.w.relays[1].core.transit().unwrap();
        assert!(transit.passed.packets > 0);
        // The first relay already knows the limit of its own link.
        assert_eq!(transit.over_limit.packets > 0, limit != 2);
    }
}

// Hostile relays

/// Three relays where the last one is replaced by one that does whatever it wants.
fn with_hostile(n: &NetworkKey) -> (Mesh, Hostile, usize) {
    let m = Mesh::new(3, 0, &[n]);
    let mut m = m.start();
    m.w.wait(40 * SECOND);
    m.w.relays[2].is_stopped = true;
    let (id, key, now) = (m.id(1), m.w.relays[2].key.clone(), m.w.now);
    let bad = Hostile::connect(&mut m.w.relays[1].core, id, key, peering::PROTOCOL, now);
    assert!(bad.session.is_some());
    (m, bad, 1)
}

#[test]
fn only_the_controller_sends_plans() {
    let n = network();
    let (mut m, mut bad, victim) = with_hostile(&n);
    let peers = |m: &Mesh| m.w.relays[victim].core.peers().len();
    assert_eq!(peers(&m), 2);
    let empty = Plan::default().encode().unwrap();
    let parts = Message::plan(plan_id(&empty), &empty).unwrap();
    let now = m.w.now;
    let core = &mut m.w.relays[victim].core;
    for part in &parts {
        bad.tell(core, part, now);
        // Neither can it pretend that the message only passes through.
        let message = part.encode().unwrap();
        for behind in [vec![], vec![(&bad.key.node_id()).into()]] {
            let routed = Message::Routed { ahead: vec![], behind, message: message.clone() };
            bad.tell(core, &routed, now);
        }
    }
    assert_eq!(peers(&m), 2);
    let from_controller = vec![m.tag(0)];
    let message = parts[0].encode().unwrap();
    let routed = Message::Routed { ahead: vec![], behind: from_controller, message };
    bad.tell(&mut m.w.relays[victim].core, &routed, now);
    assert_eq!(peers(&m), 2);
}

#[test]
fn members_cannot_send_packets_in_circles() {
    let n = network();
    let (mut m, mut bad, victim) = with_hostile(&n);
    let nodes: Vec<_> = (0..2).map(|i| m.w.member(i, &n)).collect();
    let now = m.w.now;
    let own = bad.key.relay_address(n.id().as_bytes(), &key().node_id());
    let stranger = key();
    let unknown = stranger.relay_address(n.id().as_bytes(), &key().node_id());
    let (controller, itself, back) = (m.tag(0), m.tag(victim), RelayTag::from(&bad.key.node_id()));
    let mut passed = |route: &[RelayTag], to, source| {
        let inner = Relayed { destination: to, source, packet: b"x" };
        let f = Forwarded { route: route.to_vec(), group: group(&n).tag(), inner };
        let packet = f.encode().unwrap();
        bad.raw.clear();
        bad.exchange(&mut m.w.relays[victim].core, &packet, now);
        bad.raw.iter().any(|p| Forwarded::decode(p).is_ok() || Relayed::decode(p).is_ok())
    };
    // As it should be, for a node here and at another relay.
    assert!(passed(&[], nodes[1].1, own) && passed(&[], nodes[0].1, own));
    assert!(passed(&[controller], own, own));
    for route in [&[back][..], &[itself], &[back, controller], &[itself, controller]] {
        assert!(!passed(route, nodes[0].1, own), "{route:?}");
    }
    assert!(!passed(&[], own, own));
    assert!(!passed(&[controller], nodes[1].1, own));
    assert!(!passed(&[controller], unknown, own));
    assert!(!passed(&[(&stranger.node_id()).into()], nodes[0].1, own));
    assert!(!passed(&[], nodes[1].1, unknown));
    // Which node it comes from can only be checked by the first relay.
    assert!(passed(&[], nodes[1].1, nodes[0].1));
}

/// Others that share something with one relay cannot use the mesh, nor does the mesh use them.
#[test]
fn other_relays_stay_outside() {
    let n = network();
    let mut m = Mesh::new(3, 0, &[&n]).start();
    let (outside, inside) = (key(), m.w.relays[2].key.clone());
    m.w.relays[1].settings.peers.push(PeerSettings {
        name: "outside".into(),
        node: outside.node_id(),
        hosts: Vec::new(),
        groups: vec![group(&n)],
        rate: 0,
    });
    m.w.restart(1);
    m.w.wait(20 * SECOND);
    m.w.relays[2].is_stopped = true;
    let nodes: Vec<_> = (0..2).map(|i| m.w.member(i, &n)).collect();
    let (id, now, r0) = (m.id(1), m.w.now, m.tag(0));
    let core = &mut m.w.relays[1].core;
    let mut join = |key: &Arc<SecretKey>, host: u8| {
        let mut h = Hostile::connect_from(core, id, key.clone(), host, peering::PROTOCOL, now);
        for _ in 0..2 {
            h.tell(core, &Message::Ping { nonce: 1, padding: 0 }, now);
        }
        assert!(h.session.is_some());
        h
    };
    let (mut out, mut inn) = (join(&outside, 1), join(&inside, 2));
    let of = |key: &SecretKey| key.relay_address(n.id().as_bytes(), &key.node_id());
    let tag = |key: &SecretKey| RelayTag::from(&key.node_id());
    let mut passed = |by: &mut Hostile, route: &[RelayTag], to, source| {
        let inner = Relayed { destination: to, source, packet: b"x" };
        let f = Forwarded { route: route.to_vec(), group: group(&n).tag(), inner };
        by.raw.clear();
        by.exchange(&mut m.w.relays[1].core, &f.encode().unwrap(), now);
        by.raw.iter().any(|p| Forwarded::decode(p).is_ok() || Relayed::decode(p).is_ok())
    };
    // Each may send to nodes here.
    assert!(passed(&mut out, &[], nodes[1].1, of(&outside)));
    assert!(passed(&mut inn, &[], nodes[1].1, of(&inside)));
    // Nothing goes from outside to another member, or back.
    assert!(passed(&mut inn, &[], nodes[0].1, of(&inside)));
    assert!(!passed(&mut out, &[], nodes[0].1, of(&outside)));
    assert!(!passed(&mut inn, &[], of(&outside), of(&inside)));
    assert!(!passed(&mut inn, &[tag(&outside)], nodes[0].1, of(&inside)));
    assert!(!passed(&mut inn, &[r0], of(&outside), of(&inside)));
    // Neither can speak for the other.
    assert!(!passed(&mut out, &[], nodes[1].1, of(&inside)));
    assert!(!passed(&mut inn, &[], nodes[1].1, of(&outside)));

    // The same for messages.
    let message = Message::Ping { nonce: 9, padding: 0 }.encode().unwrap();
    let mut answered = |by: &mut Hostile, ahead: Vec<RelayTag>, behind: Vec<RelayTag>| {
        by.received.clear();
        by.raw.clear();
        let routed = Message::Routed { ahead, behind, message: message.clone() };
        by.tell(&mut m.w.relays[1].core, &routed, now);
        !by.raw.is_empty() || by.received.iter().any(|m| matches!(m, Message::Routed { .. }))
    };
    assert!(answered(&mut inn, vec![], vec![]) && answered(&mut inn, vec![r0], vec![]));
    assert!(!answered(&mut out, vec![], vec![]) && !answered(&mut out, vec![r0], vec![]));
    assert!(!answered(&mut inn, vec![tag(&outside)], vec![]));
    assert!(!answered(&mut inn, vec![], vec![tag(&outside)]));
}

#[test]
fn messages_do_not_travel_in_circles() {
    let n = network();
    let (mut m, mut bad, victim) = with_hostile(&n);
    let now = m.w.now;
    let (controller, itself) = (m.tag(0), m.tag(victim));
    let back = RelayTag::from(&bad.key.node_id());
    let ping = Message::Ping { nonce: 9, padding: 0 };
    let mut answers = |ahead: &[RelayTag], behind: &[RelayTag], msg: &Message| {
        let (ahead, behind) = (ahead.to_vec(), behind.to_vec());
        let routed = Message::Routed { ahead, behind, message: msg.encode().unwrap() };
        bad.received.clear();
        bad.raw.clear();
        bad.tell(&mut m.w.relays[victim].core, &routed, now);
        let is_answer = |m: &Message| matches!(m, Message::Routed { .. });
        (bad.received.iter().filter(|m| is_answer(m)).cloned().collect::<Vec<_>>(), bad.raw.len())
    };
    let pong = Message::Pong { nonce: 9 }.encode().unwrap();
    let expected = Message::Routed { ahead: vec![], behind: vec![], message: pong.clone() };
    assert_eq!(answers(&[], &[], &ping), (vec![expected], 0));
    // It says that others are between, so the answer goes there.
    let expected = Message::Routed { ahead: vec![controller], behind: vec![], message: pong };
    assert_eq!(answers(&[], &[controller], &ping), (vec![expected], 0));
    // To another relay.
    assert_eq!(answers(&[controller], &[], &ping), (vec![], 1));
    for ahead in [&[back][..], &[itself], &[RelayTag([1; 3])]] {
        assert_eq!(answers(ahead, &[], &ping), (vec![], 0));
    }
    // From a relay that does not exist, or a message within another one.
    assert_eq!(answers(&[], &[RelayTag([1; 3])], &ping), (vec![], 0));
    let nested = Message::Routed { ahead: vec![], behind: vec![], message: ping.encode().unwrap() };
    assert_eq!(answers(&[], &[], &nested), (vec![], 0));
}

#[test]
fn false_reports_do_not_attract_packets() {
    let n = network();
    let mut m = Mesh::new(3, 0, &[&n]);
    m.delay(0, 1, 30);
    let mut m = m.start();
    m.w.wait(40 * SECOND);
    assert_eq!(m.way(1, 0), Some(vec![]));
    let (id, key) = (m.id(0), m.w.relays[2].key.clone());
    m.w.relays[2].is_stopped = true;
    let now = m.w.now;
    let mut bad = Hostile::connect(&mut m.w.relays[0].core, id, key, peering::PROTOCOL, now);
    let quality = Some(Quality { micros: 1, loss: 0 });
    let links = [0, 1].map(|i| LinkReport { relay: m.tag(i), quality });
    for _ in 0..120 {
        let report = Message::Report { plan: 0, links: links.to_vec() };
        let now = m.w.now;
        bad.tell(&mut m.w.relays[0].core, &report, now);
        m.w.wait(500 * MS);
    }
    assert_eq!((m.way(0, 1), m.way(1, 0)), (Some(vec![]), Some(vec![])));
    // Strangers do not get a plan.
    let now: Time = m.w.now;
    let stranger =
        Hostile::connect(&mut m.w.relays[0].core, id, common::key(), peering::PROTOCOL, now);
    assert!(stranger.session.is_none());
}

// Everything at once

#[test]
fn it_always_recovers() {
    let seeds = std::env::var("SEEDS").map_or(20, |s| s.parse().unwrap());
    for seed in 0..seeds {
        let n = network();
        let count = 3 + seed as usize % 4;
        let controller = seed as usize / 4 % (count + 1);
        let mut m = Mesh::new(count, controller, &[&n]);
        m.w.random = seed;
        for _ in 0..10 {
            m.w.chance(0);
        }
        // A tree, and maybe some more.
        let mut links = HashSet::new();
        for i in 1..count {
            links.insert(((m.w.random >> 33) as usize % i, i));
            m.w.chance(0);
            for j in 0..i {
                if m.w.chance(40) {
                    links.insert((j, i));
                }
            }
        }
        let mut links: Vec<_> = links.into_iter().collect();
        links.sort_unstable();
        m.link(&links);
        for i in 0..count {
            for j in 0..i {
                m.w.chance(0);
                m.delay(i, j, 5 + (m.w.random >> 33) as u32 % 60);
            }
        }
        let mut m = m.start();
        let nodes = m.members(&n);
        let total = m.w.relays.len();
        let mut numbers = Vec::new();
        for _ in 0..30 {
            let (relay, other) = (m.w.random as usize % total, (m.w.random >> 20) as usize % total);
            match m.w.random >> 40 & 7 {
                0 => m.w.restart(relay),
                1 => m.w.relays[relay].is_stopped = !m.w.relays[relay].is_stopped,
                2 | 3 if relay != other => m.w.set_cut(relay, other, true),
                4 | 5 if relay != other => m.w.set_cut(relay, other, false),
                6 => m.w.loss = 30 - m.w.loss,
                _ => m.w.without_udp = !m.w.without_udp,
            }
            for _ in 0..5 {
                for a in 0..nodes.len() {
                    m.w.chance(0);
                    let b = (m.w.random >> 33) as usize % nodes.len();
                    if a != b {
                        numbers.push(m.send(nodes[a], nodes[b]));
                    }
                }
                m.w.chance(0);
                let time = (m.w.random >> 35) % 1500;
                m.w.wait(Duration::from_millis(time));
            }
        }
        // No packet was ever twice at the same relay.
        for number in numbers {
            let path = m.path(number);
            assert!(path.len() <= 4, "seed {seed}: {path:?}");
            assert_eq!(path.iter().collect::<HashSet<_>>().len(), path.len(), "seed {seed}");
        }
        for r in 0..total {
            if m.w.relays[r].is_stopped {
                m.w.restart(r);
            }
        }
        (m.w.without_udp, m.w.loss) = (false, 0);
        m.w.cut.clear();
        m.w.wait(120 * SECOND);
        let nodes = m.members(&n);
        // Three links are the most that a packet can take.
        let mut distance = vec![vec![9; count]; count];
        for (a, b) in &links {
            (distance[*a][*b], distance[*b][*a]) = (1, 1);
        }
        for k in 0..count {
            for a in 0..count {
                for b in 0..count {
                    distance[a][b] = distance[a][b].min(distance[a][k] + distance[k][b]);
                }
            }
        }
        for a in 0..count {
            for b in (0..count).filter(|b| *b != a) {
                if distance[a][b] > 3 {
                    assert_eq!(m.way(a, b), None);
                    continue;
                }
                let path = m.trace(nodes[a], nodes[b]);
                assert!((2..=4).contains(&path.len()), "seed {seed}: {path:?}");
                assert_eq!(m.w.find(nodes[a], m.w.id(nodes[b].0)), Some(nodes[b].1), "seed {seed}");
            }
        }
        assert!(m.w.flying.len() < 1000, "seed {seed}: {}", m.w.flying.len());
    }
}
