//! Several relays that pass on packets for each other, in a simulated network.

mod common;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{Client, NOW, TOKEN, certificate, key};
use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Access, Document, FromRelay, Refusal, ToRelay};
use plymesh_proto::handshake::{Config, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::Limits;
use plymesh_proto::membership::{NetworkKey, RevocationList};
use plymesh_proto::peering::{self, Message};
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{Forwarded, MAX_DATAGRAM, MAX_PACKET, RelayAddress, RelayTag, Relayed, Time};
use plymesh_relay::core::{
    Core, Group, GroupLimits, PeerSettings, Settings, Target, Task, hash_token,
};

const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
/// One way.
const BETWEEN_RELAYS: Duration = Duration::from_millis(20);
const TO_NODES: Duration = Duration::from_millis(5);
const UNLIMITED: GroupLimits = GroupLimits { nodes: 100, rate: 0, node_rate: None };

struct RelayHost {
    key: Arc<SecretKey>,
    settings: Settings,
    core: Core,
    /// What it has saved.
    lists: HashMap<String, Vec<u8>>,
    /// Pairs with the end at the other relay.
    streams: HashMap<Remote, (usize, Remote)>,
}

struct Node {
    relay: usize,
    remote: Remote,
    client: Client,
}

/// Where a packet is on its way to, and where it seems to come from.
#[derive(Clone, Copy)]
enum End {
    Relay(usize),
    Node(usize),
}

struct World {
    now: Time,
    relays: Vec<RelayHost>,
    nodes: Vec<Node>,
    flying: BTreeMap<(Time, u64), (End, Remote, Vec<u8>)>,
    count: u64,
    /// Between relays, in both directions.
    cut: HashSet<(usize, usize)>,
    without_udp: bool,
    without_tcp: bool,
    /// Of packets between relays, in percent.
    loss: u64,
    random: u64,
    /// What relays sent each other over UDP or streams, without handshakes.
    between: Vec<(usize, usize, Vec<u8>)>,
    connections: u64,
}

fn addr(relay: usize) -> SocketAddr {
    ([10, 1, 0, relay as u8], 443).into()
}

fn settings(networks: &[&NetworkKey]) -> Settings {
    Settings {
        public: false,
        nodes: HashMap::new(),
        tokens: HashMap::from([(hash_token(TOKEN), None)]),
        access: UNLIMITED,
        networks: networks.iter().map(|n| (n.id(), UNLIMITED)).collect(),
        node_rate: 0,
        total_rate: 0,
        sessions: 100,
        peers: Vec::new(),
    }
}

fn group(network: &NetworkKey) -> Group {
    Group::Network(network.id())
}

impl World {
    fn new(count: usize, networks: &[&NetworkKey]) -> Self {
        let now = 1000 * SECOND;
        let relays = (0..count).map(|_| {
            let (key, settings) = (key(), settings(networks));
            let core = Core::new(key.clone(), settings.clone(), Limits::default(), now).unwrap();
            RelayHost { key, settings, core, lists: HashMap::new(), streams: HashMap::new() }
        });
        Self {
            now,
            relays: relays.collect(),
            nodes: Vec::new(),
            flying: BTreeMap::new(),
            count: 0,
            cut: HashSet::new(),
            without_udp: false,
            without_tcp: false,
            loss: 0,
            random: 1,
            between: Vec::new(),
            connections: 0,
        }
    }

    /// Two relays that share everything in `groups`. The first one connects, and the other
    /// one does, too, if `both` is set.
    fn pair(networks: &[&NetworkKey], groups: &[Group], both: bool) -> Self {
        let mut w = Self::new(2, networks);
        w.join(0, 1, groups, both);
        w.wait(SECOND);
        assert!(w.is_joined(0, 1) && w.is_joined(1, 0));
        w
    }

    fn peer(&self, relay: usize, connects: bool, groups: &[Group]) -> PeerSettings {
        PeerSettings {
            name: format!("r{relay}"),
            node: self.relays[relay].key.node_id(),
            hosts: if connects { vec![format!("r{relay}:443")] } else { Vec::new() },
            groups: groups.to_vec(),
            rate: 0,
        }
    }

    fn join(&mut self, a: usize, b: usize, groups: &[Group], both: bool) {
        let (to_b, to_a) = (self.peer(b, true, groups), self.peer(a, both, groups));
        self.relays[a].settings.peers.push(to_b);
        self.relays[b].settings.peers.push(to_a);
        self.restart(a);
        self.restart(b);
    }

    fn unix(&self) -> u64 {
        NOW + self.now.as_secs() - 1000
    }

    /// Without telling anyone.
    fn restart(&mut self, i: usize) {
        let streams: Vec<_> = self.relays[i].streams.drain().map(|(_, end)| end).collect();
        for (other, remote) in streams {
            self.close(other, remote);
        }
        let r = &mut self.relays[i];
        r.core = Core::new(r.key.clone(), r.settings.clone(), Limits::default(), self.now).unwrap();
        r.settings.check(&r.key.node_id()).unwrap();
        r.lists.values().for_each(|signed| r.core.restore(signed).unwrap());
    }

    fn close(&mut self, relay: usize, remote: Remote) {
        self.relays[relay].streams.remove(&remote);
        self.relays[relay].core.on_disconnect(&remote, self.now);
    }

    fn is_cut(&self, a: usize, b: usize) -> bool {
        self.cut.contains(&(a.min(b), a.max(b)))
    }

    fn set_cut(&mut self, a: usize, b: usize, cut: bool) {
        match cut {
            true => self.cut.insert((a.min(b), a.max(b))),
            false => self.cut.remove(&(a.min(b), a.max(b))),
        };
    }

    fn is_joined(&self, a: usize, b: usize) -> bool {
        let name = format!("r{b}");
        self.relays[a].core.peers().any(|p| p.name == name && p.remote.is_some())
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.random =
            self.random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.random >> 33) % 100 < percent
    }

    fn fly(&mut self, time: Duration, to: End, from: Remote, packet: Vec<u8>) {
        self.count += 1;
        self.flying.insert((self.now + time, self.count), (to, from, packet));
    }

    fn send(&mut self, i: usize, to: Remote, packet: Vec<u8>) {
        assert!(packet.len() <= MAX_DATAGRAM);
        let node = self.nodes.iter().position(|n| n.relay == i && n.remote == to);
        if let Some(n) = node {
            return self.fly(TO_NODES, End::Node(n), to, packet);
        }
        let (other, from) = match to {
            Remote::Udp(a) => {
                let Some(j) = (0..self.relays.len()).find(|j| addr(*j) == a) else { return };
                (j, Remote::Udp(addr(i)))
            }
            to => match self.relays[i].streams.get(&to) {
                Some(end) => *end,
                None => return,
            },
        };
        if self.is_cut(i, other) || to.is_udp() && (self.without_udp || self.chance(self.loss)) {
            return;
        }
        self.between.push((i, other, packet.clone()));
        self.fly(BETWEEN_RELAYS, End::Relay(other), from, packet);
    }

    fn start(&mut self, i: usize, task: Task) {
        let now = self.now;
        match task {
            Task::Resolve { peer, hosts } => {
                let number = |host: &String| host[1..].split(':').next().unwrap().parse().unwrap();
                let target = |host: String| Target { addr: addr(number(&host)), host };
                let targets = hosts.into_iter().map(target).collect();
                self.relays[i].core.on_resolved(peer, targets, now);
            }
            Task::Connect { peer, target, .. } => {
                self.connections += 2;
                let end = |addr, connection| Remote::Stream { addr, connection };
                let ours = end(target.addr, self.connections);
                let theirs = end(addr(i), self.connections + 1);
                self.relays[i].core.on_connecting(peer, ours, now);
                let j = (0..self.relays.len()).find(|j| addr(*j) == target.addr).unwrap();
                if self.is_cut(i, j) || self.without_tcp {
                    return self.relays[i].core.on_disconnect(&ours, now);
                }
                self.relays[i].streams.insert(ours, (j, theirs));
                self.relays[j].streams.insert(theirs, (i, ours));
            }
        }
    }

    fn settle(&mut self) {
        let unix = self.unix();
        loop {
            let mut quiet = true;
            for i in 0..self.relays.len() {
                while let Some((to, packet)) = self.relays[i].core.poll(self.now, unix) {
                    self.send(i, to, packet);
                    quiet = false;
                }
                while let Some(task) = self.relays[i].core.next_task() {
                    self.start(i, task);
                    quiet = false;
                }
                let r = &mut self.relays[i];
                for list in r.core.take_revocation_lists() {
                    r.lists.insert(list.network.to_string(), list.signed);
                }
            }
            for i in 0..self.nodes.len() {
                let (n, now) = (&mut self.nodes[i], self.now);
                let (relay, from) = (n.relay, n.remote);
                for packet in n.client.poll(now) {
                    self.fly(TO_NODES, End::Relay(relay), from, packet);
                    quiet = false;
                }
            }
            if quiet {
                return;
            }
        }
    }

    fn next(&self) -> Time {
        let relays = self.relays.iter().map(|r| r.core.next_wakeup());
        let first = self.flying.keys().next().map(|(at, _)| *at);
        relays.chain(first).min().unwrap()
    }

    fn wait(&mut self, time: Duration) {
        let end = self.now + time;
        self.settle();
        let mut turns = 0;
        while self.next() < end {
            turns += 1;
            assert!(turns < 200_000, "busy without progress");
            self.now = self.now.max(self.next());
            let unix = self.unix();
            while let Some(e) = self.flying.first_entry().filter(|e| e.key().0 <= self.now) {
                let (to, from, packet) = e.remove();
                match to {
                    End::Relay(i) => self.relays[i].core.receive(from, &packet, self.now, unix),
                    End::Node(i) => self.nodes[i].client.receive(&packet, self.now),
                }
            }
            self.settle();
        }
        self.now = end;
        self.settle();
    }

    // Nodes

    fn connect_as(&mut self, key: Arc<SecretKey>, relay: usize) -> usize {
        let client = Client::new(key, self.relays[relay].key.node_id(), self.now);
        let remote = Remote::Udp(([10, 2, 0, self.nodes.len() as u8], 4000).into());
        self.nodes.push(Node { relay, remote, client });
        self.wait(200 * MS);
        assert!(self.nodes.last().unwrap().client.session.is_some());
        self.nodes.len() - 1
    }

    fn node(&mut self, i: usize) -> &mut Client {
        &mut self.nodes[i].client
    }

    fn id(&self, i: usize) -> NodeId {
        self.nodes[i].client.node()
    }

    /// A new node with a token, and its address.
    fn with_token(&mut self, relay: usize) -> (usize, RelayAddress) {
        let i = self.connect_as(key(), relay);
        let now = self.now;
        let request = self.node(i).register(Access::Token(TOKEN.to_vec()), now);
        self.wait(20 * MS);
        (i, self.node(i).registered(request).unwrap())
    }

    fn admit(&mut self, i: usize, network: &NetworkKey) -> Result<RelayAddress, Refusal> {
        let (now, certificate) = (self.now, certificate(network, self.id(i)));
        let request = self.node(i).upload(Document::Certificate, &certificate, now);
        self.wait(20 * MS);
        let n = self.node(i);
        n.registered(request).ok_or_else(|| n.refused(request).unwrap())
    }

    /// A new member of a network, and its address.
    fn member(&mut self, relay: usize, network: &NetworkKey) -> (usize, RelayAddress) {
        let i = self.connect_as(key(), relay);
        (i, self.admit(i, network).unwrap())
    }

    fn ask(&mut self, from: (usize, RelayAddress), node: NodeId) -> u32 {
        let now = self.now;
        let request = self.node(from.0).request();
        self.node(from.0).send(&ToRelay::Lookup { request, from: from.1, node }, now);
        request
    }

    /// Returns `None` if the relay says that it is not there.
    fn find(&mut self, from: (usize, RelayAddress), node: NodeId) -> Option<RelayAddress> {
        let request = self.ask(from, node);
        self.wait(1100 * MS);
        match self.node(from.0).answer(request) {
            Some(FromRelay::Found { address, .. }) => *address,
            other => panic!("{other:?}"),
        }
    }

    /// Whether packets of the largest size get through.
    fn passes(&mut self, from: (usize, RelayAddress), to: (usize, RelayAddress)) -> bool {
        let payload = [7; MAX_PACKET];
        self.node(to.0).relayed.clear();
        self.node(from.0).relay(from.1, to.1, &payload);
        self.wait(100 * MS);
        std::mem::take(&mut self.node(to.0).relayed) == [(from.1, payload.to_vec())]
    }

    fn assert_connected(&mut self, a: (usize, RelayAddress), b: (usize, RelayAddress)) {
        assert_eq!(self.find(a, self.id(b.0)), Some(b.1));
        assert_eq!(self.find(b, self.id(a.0)), Some(a.1));
        assert!(self.passes(a, b) && self.passes(b, a));
    }

    fn revoke(&mut self, by: usize, signed: &[u8]) {
        let now = self.now;
        let request = self.node(by).upload(Document::RevocationList, signed, now);
        self.wait(200 * MS);
        assert!(matches!(self.node(by).answer(request), Some(FromRelay::Accepted { .. })));
    }

    /// Everything that is not a control message or handshake and was sent between relays.
    fn forwarded(&self) -> usize {
        self.between.iter().filter(|(.., p)| Forwarded::decode(p).is_ok()).count()
    }
}

fn network() -> NetworkKey {
    NetworkKey::generate().unwrap()
}

fn list(network: &NetworkKey, sequence: u64, revoked: &[NodeId]) -> Vec<u8> {
    let revoked = revoked.iter().map(|n| (*n, 1)).collect();
    network.revoke(&RevocationList { sequence, revoked }).unwrap()
}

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
        let usage = w.relays[1].core.peers().next().unwrap();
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
    let udp = |w: &World| {
        [0, 1].map(|i| w.relays[i].core.peers().next().unwrap().remote.map(|r| r.is_udp()))
    };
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

/// A node and its address.
type At = (usize, RelayAddress);

/// Sends as many packets as possible for some seconds, and returns the bytes per second that
/// arrive at each.
fn rates(w: &mut World, all: &[(At, At)]) -> Vec<f64> {
    const SIZE: usize = 1000;
    all.iter().for_each(|(_, to)| w.node(to.0).relayed.clear());
    // First uses up what may be sent at once.
    for second in 0..12 {
        if second == 2 {
            all.iter().for_each(|(_, to)| w.node(to.0).relayed.clear());
        }
        for _ in 0..100 {
            for ((from, source), (_, to)) in all {
                for _ in 0..25 {
                    w.node(*from).relay(*source, *to, &[0; SIZE]);
                }
            }
            w.wait(10 * MS);
        }
        w.between.clear();
    }
    let bytes = |to: usize| w.nodes[to].client.relayed.len() * (SIZE + Relayed::OVERHEAD);
    all.iter().map(|(_, to)| bytes(to.0) as f64 / 10.0).collect()
}

fn assert_near(rate: f64, expected: f64) {
    assert!((0.95..1.05).contains(&(rate / expected)), "{rate} instead of {expected}");
}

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

/// Another relay that is configured as a peer and does whatever it wants.
struct Hostile {
    key: Arc<SecretKey>,
    remote: Remote,
    session: Option<(Session, PathId)>,
    received: Vec<Message>,
    raw: Vec<Vec<u8>>,
}

impl Hostile {
    fn connect(
        relay: &mut Core,
        id: NodeId,
        key: Arc<SecretKey>,
        protocol: &[u8],
        now: Time,
    ) -> Self {
        let config = Config::new(key.clone(), Purpose::Relay, protocol).unwrap();
        let mut attempt = Attempt::connect(config, id, now).unwrap();
        let remote = Remote::Udp(([10, 9, 0, 1], 443).into());
        let mut session = None;
        for _ in 0..10 {
            while let Some(p) = attempt.poll(now) {
                relay.receive(remote, &p, now, NOW);
            }
            while let Some((to, p)) = relay.poll(now, NOW) {
                if to == remote
                    && let Ok(Some(e)) = attempt.receive(&p, now)
                {
                    session = Some(e.session);
                }
            }
        }
        let session = session.map(|mut s| {
            let path = s.open_path().unwrap();
            (s, path)
        });
        let mut out = Self { key, remote, session, received: Vec::new(), raw: Vec::new() };
        if out.session.is_some() {
            out.tell(relay, &Message::Pong { nonce: 0 }, now);
        }
        out
    }

    fn exchange(&mut self, relay: &mut Core, packet: &[u8], now: Time) {
        relay.receive(self.remote, packet, now, NOW);
        while let Some((to, p)) = relay.poll(now, NOW) {
            let (session, _) = self.session.as_mut().unwrap();
            if to == self.remote && destination(&p).is_some() {
                if let Ok(Event::Data(data)) = session.open(&p, now).map(|r| r.event) {
                    self.received.extend(Message::decode(&data).unwrap());
                }
            } else {
                self.raw.push(p);
            }
        }
    }

    fn tell(&mut self, relay: &mut Core, msg: &Message, now: Time) {
        let (session, path) = self.session.as_mut().unwrap();
        let p = session.seal(*path, &msg.encode().unwrap(), now).unwrap();
        self.exchange(relay, &p, now);
    }
}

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
    assert_eq!(w.relays[0].core.peers().next().unwrap().remote, None);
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
