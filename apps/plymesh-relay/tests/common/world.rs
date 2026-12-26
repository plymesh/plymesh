//! Several relays and nodes in a simulated network.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use plymesh_proto::attempt::Attempt;
use plymesh_proto::carrier::Remote;
use plymesh_proto::control::{Access, Document, FromRelay, Refusal, ToRelay};
use plymesh_proto::handshake::{Config, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::Limits;
use plymesh_proto::membership::{NetworkKey, RevocationList};
use plymesh_proto::peering::Message;
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::{Forwarded, MAX_DATAGRAM, MAX_PACKET, RelayAddress, RelayTag, Relayed, Time};
use plymesh_relay::core::{
    Core, Group, GroupLimits, PeerSettings, Settings, Target, Task, hash_token,
};

use crate::common::{Client, NOW, TOKEN, certificate, key};

pub const MS: Duration = Duration::from_millis(1);
pub const SECOND: Duration = Duration::from_secs(1);
/// One way.
pub const BETWEEN_RELAYS: Duration = Duration::from_millis(20);
pub const TO_NODES: Duration = Duration::from_millis(5);
pub const UNLIMITED: GroupLimits = GroupLimits { nodes: 100, rate: 0, node_rate: None };

pub struct RelayHost {
    pub key: Arc<SecretKey>,
    pub settings: Settings,
    pub core: Core,
    /// What it has saved.
    pub lists: HashMap<String, Vec<u8>>,
    pub plan: Option<Vec<u8>>,
    /// It neither sends nor receives.
    pub is_stopped: bool,
    /// Pairs with the end at the other relay.
    pub streams: HashMap<Remote, (usize, Remote)>,
}

pub struct Node {
    pub relay: usize,
    pub remote: Remote,
    pub client: Client,
}

/// Where a packet is on its way to, and where it seems to come from.
#[derive(Clone, Copy)]
pub enum End {
    Relay(usize),
    Node(usize),
}

pub struct World {
    pub now: Time,
    pub relays: Vec<RelayHost>,
    pub nodes: Vec<Node>,
    pub flying: BTreeMap<(Time, u64), (End, Remote, Vec<u8>)>,
    pub count: u64,
    /// Between relays, in both directions.
    pub cut: HashSet<(usize, usize)>,
    pub without_udp: bool,
    pub without_tcp: bool,
    /// Of packets between relays, in percent.
    pub loss: u64,
    /// Others than usual between two relays, one way.
    pub delays: HashMap<(usize, usize), Duration>,
    pub losses: HashMap<(usize, usize), u64>,
    pub random: u64,
    /// What relays sent each other over UDP or streams, without handshakes.
    pub between: Vec<(usize, usize, Vec<u8>)>,
    pub connections: u64,
}

pub fn sorted(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

pub fn addr(relay: usize) -> SocketAddr {
    ([10, 1, 0, relay as u8], 443).into()
}

pub fn settings(networks: &[&NetworkKey]) -> Settings {
    Settings {
        public: false,
        nodes: HashMap::new(),
        tokens: HashMap::from([(hash_token(TOKEN), None)]),
        access: UNLIMITED,
        networks: networks.iter().map(|n| (n.id(), UNLIMITED)).collect(),
        node_rate: 0,
        total_rate: 0,
        sessions: 100,
        callback: None,
        peers: Vec::new(),
        mesh: None,
        controller: None,
    }
}

pub fn group(network: &NetworkKey) -> Group {
    Group::Network(network.id())
}

impl World {
    pub fn new(count: usize, networks: &[&NetworkKey]) -> Self {
        let now = 1000 * SECOND;
        let mut tags = HashSet::new();
        let mut new_key = || {
            loop {
                let key = key();
                // With so many tests, some IDs do begin in the same way.
                if tags.insert(RelayTag::from(&key.node_id())) {
                    return key;
                }
            }
        };
        let relays = (0..count).map(|_| {
            let (key, settings) = (new_key(), settings(networks));
            let core = Core::new(key.clone(), settings.clone(), Limits::default(), now).unwrap();
            RelayHost {
                key,
                settings,
                core,
                lists: HashMap::new(),
                plan: None,
                is_stopped: false,
                streams: HashMap::new(),
            }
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
            delays: HashMap::new(),
            losses: HashMap::new(),
            random: 1,
            between: Vec::new(),
            connections: 0,
        }
    }

    /// Two relays that share everything in `groups`. The first one connects, and the other
    /// one does, too, if `both` is set.
    pub fn pair(networks: &[&NetworkKey], groups: &[Group], both: bool) -> Self {
        let mut w = Self::new(2, networks);
        w.join(0, 1, groups, both);
        w.wait(SECOND);
        assert!(w.is_joined(0, 1) && w.is_joined(1, 0));
        w
    }

    pub fn peer(&self, relay: usize, connects: bool, groups: &[Group]) -> PeerSettings {
        PeerSettings {
            name: format!("r{relay}"),
            node: self.relays[relay].key.node_id(),
            hosts: if connects { vec![format!("r{relay}:443")] } else { Vec::new() },
            groups: groups.to_vec(),
            rate: 0,
        }
    }

    pub fn join(&mut self, a: usize, b: usize, groups: &[Group], both: bool) {
        let (to_b, to_a) = (self.peer(b, true, groups), self.peer(a, both, groups));
        self.relays[a].settings.peers.push(to_b);
        self.relays[b].settings.peers.push(to_a);
        self.restart(a);
        self.restart(b);
    }

    pub fn unix(&self) -> u64 {
        NOW + self.now.as_secs() - 1000
    }

    /// Without telling anyone.
    pub fn restart(&mut self, i: usize) {
        let streams: Vec<_> = self.relays[i].streams.drain().map(|(_, end)| end).collect();
        for (other, remote) in streams {
            self.close(other, remote);
        }
        let r = &mut self.relays[i];
        r.is_stopped = false;
        r.core = Core::new(r.key.clone(), r.settings.clone(), Limits::default(), self.now).unwrap();
        r.settings.check(&r.key.node_id()).unwrap();
        r.lists.values().for_each(|signed| r.core.restore(signed).unwrap());
        r.plan.iter().for_each(|plan| r.core.restore_plan(plan, self.now).unwrap());
    }

    pub fn close(&mut self, relay: usize, remote: Remote) {
        self.relays[relay].streams.remove(&remote);
        self.relays[relay].core.on_disconnect(&remote, self.now);
    }

    pub fn is_cut(&self, a: usize, b: usize) -> bool {
        self.cut.contains(&sorted(a, b)) || self.relays[a].is_stopped || self.relays[b].is_stopped
    }

    pub fn set_cut(&mut self, a: usize, b: usize, cut: bool) {
        match cut {
            true => self.cut.insert(sorted(a, b)),
            false => self.cut.remove(&sorted(a, b)),
        };
    }

    pub fn is_joined(&self, a: usize, b: usize) -> bool {
        let name = format!("r{b}");
        self.relays[a].core.peers().iter().any(|p| p.name == name && p.remote.is_some())
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.random =
            self.random.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.random >> 33) % 100 < percent
    }

    pub fn fly(&mut self, time: Duration, to: End, from: Remote, packet: Vec<u8>) {
        self.count += 1;
        self.flying.insert((self.now + time, self.count), (to, from, packet));
    }

    pub fn send(&mut self, i: usize, to: Remote, packet: Vec<u8>) {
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
        let loss = self.losses.get(&sorted(i, other)).copied().unwrap_or(self.loss);
        if self.is_cut(i, other) || to.is_udp() && (self.without_udp || self.chance(loss)) {
            return;
        }
        self.between.push((i, other, packet.clone()));
        let time = self.delays.get(&sorted(i, other)).copied().unwrap_or(BETWEEN_RELAYS);
        self.fly(time, End::Relay(other), from, packet);
    }

    pub fn start(&mut self, i: usize, task: Task) {
        let now = self.now;
        match task {
            Task::Resolve { peer, hosts } => {
                let number = |host: &str| host[1..].split(':').next()?.parse().ok();
                let target = |host: String| Some(Target { addr: addr(number(&host)?), host });
                let targets = hosts.into_iter().filter_map(target).collect();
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

    pub fn settle(&mut self) {
        let unix = self.unix();
        loop {
            let mut quiet = true;
            for i in
                (0..self.relays.len()).filter(|i| !self.relays[*i].is_stopped).collect::<Vec<_>>()
            {
                while let Some((to, packet)) = self.relays[i].core.poll(self.now, unix) {
                    self.send(i, to, packet);
                    quiet = false;
                }
                while let Some(task) = self.relays[i].core.next_task() {
                    self.start(i, task);
                    quiet = false;
                }
                let r = &mut self.relays[i];
                r.plan = r.core.take_plan().or(r.plan.take());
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

    pub fn next(&self) -> Time {
        let relays = self.relays.iter().filter(|r| !r.is_stopped).map(|r| r.core.next_wakeup());
        let first = self.flying.keys().next().map(|(at, _)| *at);
        relays.chain(first).min().unwrap_or(Time::MAX)
    }

    pub fn wait(&mut self, time: Duration) {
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
                    End::Relay(i) if self.relays[i].is_stopped => {}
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

    pub fn connect_as(&mut self, key: Arc<SecretKey>, relay: usize) -> usize {
        let client = Client::new(key, self.relays[relay].key.node_id(), self.now);
        let remote = Remote::Udp(([10, 2, 0, self.nodes.len() as u8], 4000).into());
        self.nodes.push(Node { relay, remote, client });
        self.wait(200 * MS);
        assert!(self.nodes.last().unwrap().client.session.is_some());
        self.nodes.len() - 1
    }

    pub fn node(&mut self, i: usize) -> &mut Client {
        &mut self.nodes[i].client
    }

    /// Nodes that never say anything are removed.
    pub fn keep_alive(&mut self) {
        let now = self.now;
        let is_connected =
            |n: &&mut Node| n.client.session.as_ref().is_some_and(|(s, _)| !s.is_closed(now));
        for n in self.nodes.iter_mut().filter(is_connected) {
            n.client.send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
        }
    }

    pub fn id(&self, i: usize) -> NodeId {
        self.nodes[i].client.node()
    }

    /// A new node with a token, and its address.
    pub fn with_token(&mut self, relay: usize) -> (usize, RelayAddress) {
        let i = self.connect_as(key(), relay);
        let now = self.now;
        let request = self.node(i).register(Access::Token(TOKEN.to_vec()), now);
        self.wait(20 * MS);
        (i, self.node(i).registered(request).unwrap())
    }

    pub fn admit(&mut self, i: usize, network: &NetworkKey) -> Result<RelayAddress, Refusal> {
        let (now, certificate) = (self.now, certificate(network, self.id(i)));
        let request = self.node(i).upload(Document::Certificate, &certificate, now);
        self.wait(20 * MS);
        let n = self.node(i);
        n.registered(request).ok_or_else(|| n.refused(request).unwrap())
    }

    /// A new member of a network, and its address.
    pub fn member(&mut self, relay: usize, network: &NetworkKey) -> (usize, RelayAddress) {
        let i = self.connect_as(key(), relay);
        (i, self.admit(i, network).unwrap())
    }

    pub fn ask(&mut self, from: (usize, RelayAddress), node: NodeId) -> u32 {
        let now = self.now;
        let request = self.node(from.0).request();
        self.node(from.0).send(&ToRelay::Lookup { request, from: from.1, node }, now);
        request
    }

    /// Returns `None` if the relay says that it is not there.
    pub fn find(&mut self, from: (usize, RelayAddress), node: NodeId) -> Option<RelayAddress> {
        let request = self.ask(from, node);
        self.wait(1100 * MS);
        match self.node(from.0).answer(request) {
            Some(FromRelay::Found { address, .. }) => *address,
            other => panic!("{other:?}"),
        }
    }

    /// Whether packets of the largest size get through.
    pub fn passes(&mut self, from: (usize, RelayAddress), to: (usize, RelayAddress)) -> bool {
        let payload = [7; MAX_PACKET];
        self.node(to.0).relayed.clear();
        self.node(from.0).relay(from.1, to.1, &payload);
        self.wait(100 * MS);
        std::mem::take(&mut self.node(to.0).relayed) == [(from.1, payload.to_vec())]
    }

    pub fn assert_connected(&mut self, a: (usize, RelayAddress), b: (usize, RelayAddress)) {
        assert_eq!(self.find(a, self.id(b.0)), Some(b.1));
        assert_eq!(self.find(b, self.id(a.0)), Some(a.1));
        assert!(self.passes(a, b) && self.passes(b, a));
    }

    pub fn revoke(&mut self, by: usize, signed: &[u8]) {
        let now = self.now;
        let request = self.node(by).upload(Document::RevocationList, signed, now);
        self.wait(200 * MS);
        assert!(matches!(self.node(by).answer(request), Some(FromRelay::Accepted { .. })));
    }

    /// Everything that is not a control message or handshake and was sent between relays.
    pub fn forwarded(&self) -> usize {
        self.between.iter().filter(|(.., p)| Forwarded::decode(p).is_ok()).count()
    }
}

pub fn network() -> NetworkKey {
    NetworkKey::generate().unwrap()
}

pub fn list(network: &NetworkKey, sequence: u64, revoked: &[NodeId]) -> Vec<u8> {
    let revoked = revoked.iter().map(|n| (*n, 1)).collect();
    network.revoke(&RevocationList::new(sequence, revoked)).unwrap()
}

/// A node and its address.
pub type At = (usize, RelayAddress);

/// Sends as many packets as possible for some seconds, and returns the bytes per second that
/// arrive at each.
pub fn rates(w: &mut World, all: &[(At, At)]) -> Vec<f64> {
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

pub fn assert_near(rate: f64, expected: f64) {
    assert!((0.95..1.05).contains(&(rate / expected)), "{rate} instead of {expected}");
}

/// Another relay that is configured as a peer and does whatever it wants.
pub struct Hostile {
    pub key: Arc<SecretKey>,
    pub remote: Remote,
    pub session: Option<(Session, PathId)>,
    pub received: Vec<Message>,
    pub raw: Vec<Vec<u8>>,
}

impl Hostile {
    pub fn connect(
        relay: &mut Core,
        id: NodeId,
        key: Arc<SecretKey>,
        protocol: &[u8],
        now: Time,
    ) -> Self {
        Self::connect_from(relay, id, key, 1, protocol, now)
    }

    /// `host` distinguishes the addresses of several.
    pub fn connect_from(
        relay: &mut Core,
        id: NodeId,
        key: Arc<SecretKey>,
        host: u8,
        protocol: &[u8],
        now: Time,
    ) -> Self {
        let config = Config::new(key.clone(), Purpose::Relay, protocol).unwrap();
        let mut attempt = Attempt::connect(config, id, now).unwrap();
        let remote = Remote::Udp(([10, 9, 0, host], 443).into());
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

    pub fn exchange(&mut self, relay: &mut Core, packet: &[u8], now: Time) {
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

    pub fn tell(&mut self, relay: &mut Core, msg: &Message, now: Time) {
        let (session, path) = self.session.as_mut().unwrap();
        let p = session.seal(*path, &msg.encode().unwrap(), now).unwrap();
        self.exchange(relay, &p, now);
    }
}
