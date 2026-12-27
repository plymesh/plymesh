//! Several nodes and a relay on a simulated network.

use std::collections::BTreeMap;
use std::net::IpAddr;

use plymesh_proto::RelayAddress;
use plymesh_proto::control::{self, FromRelay, RELAY_PROTOCOL, ToRelay};
use plymesh_proto::handshake::Standing;
use plymesh_proto::session::{Event, PathId, Session};

use super::*;
use crate::nics::Nic;
use crate::transport::{Codes, ConnectionError, ReadError, WriteError};

const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
const START: Time = Duration::from_secs(1000);
const PROTOCOL: &[u8] = b"test/1";
/// Number of the relay where nodes have indices.
const RELAY: usize = 200;
/// Another one, which only accepts UDP.
const RELAY_2: usize = 199;

fn is_relay(node: usize) -> bool {
    node == RELAY || node == RELAY_2
}

fn new_key() -> Arc<SecretKey> {
    Arc::new(SecretKey::generate().unwrap())
}

fn addr(node: usize) -> SocketAddr {
    ([10, 0, 0, node as u8], 1).into()
}

/// An address where nobody is, which is tried first.
fn nowhere() -> SocketAddr {
    ([9, 0, 0, 1], 1).into()
}

fn index(address: SocketAddr) -> Option<usize> {
    (0..=RELAY).find(|n| addr(*n) == address)
}

fn proxy_addr() -> SocketAddr {
    ([10, 8, 8, 8], 3128).into()
}

/// Where a node accepts TCP connections.
fn tcp_addr(node: usize) -> SocketAddr {
    (addr(node).ip(), 2).into()
}

/// How a NAT assigns ports and what it lets in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NatKind {
    /// Anyone can send to a port that is in use.
    Open,
    /// Only IP addresses to which something was sent.
    Address,
    /// Only addresses and ports to which something was sent.
    Port,
    /// The same, and each destination sees another port.
    Symmetric,
}

struct Nat {
    kind: NatKind,
    /// Public IP addresses. Each pair of a port and a destination uses one of them.
    ips: u8,
    /// Port for a node, and for a symmetric one also for the destination.
    ports: HashMap<(usize, Option<SocketAddr>), u16>,
    /// Where something was sent from each address.
    sent: HashSet<(SocketAddr, SocketAddr)>,
}

impl Nat {
    fn new(kind: NatKind) -> Self {
        Self { kind, ips: 1, ports: HashMap::new(), sent: HashSet::new() }
    }

    fn ip(nat: usize) -> IpAddr {
        [11, 0, 0, nat as u8].into()
    }

    /// The NAT with this address.
    fn find(ip: IpAddr) -> Option<usize> {
        let IpAddr::V4(ip) = ip else { return None };
        let [11, 0, _, nat] = ip.octets() else { return None };
        Some(nat.into())
    }

    fn outgoing(&mut self, nat: usize, node: usize, to: SocketAddr) -> SocketAddr {
        let next = 1000 + self.ports.len() as u16;
        let destination = (self.kind == NatKind::Symmetric).then_some(to);
        let port = *self.ports.entry((node, destination)).or_insert(next);
        let seed = u64::from(port) << 48 | u64::from(to.port()) << 32;
        let IpAddr::V4(ip) = to.ip() else { panic!("{to}") };
        let i = Rng(seed | u64::from(ip.to_bits())).below(self.ips.into()) as u8;
        let source = ([11, 0, i, nat as u8], port).into();
        self.sent.insert((source, to));
        source
    }

    fn incoming(&self, to: SocketAddr, from: SocketAddr) -> Option<usize> {
        let node = self.ports.iter().find(|(_, p)| **p == to.port())?.0.0;
        let open = match self.kind {
            NatKind::Open => true,
            NatKind::Address => self.sent.iter().any(|(s, a)| *s == to && a.ip() == from.ip()),
            NatKind::Port | NatKind::Symmetric => self.sent.contains(&(to, from)),
        };
        open.then_some(node)
    }
}

/// A network interface of a node. Those of other nodes are on other networks.
#[derive(Debug, Clone)]
struct Card {
    up: bool,
    /// Loses everything, and nobody notices.
    silent: bool,
    nat: Option<usize>,
    delay: Duration,
    socket: Option<u32>,
    /// Bytes per second in each direction.
    rate: Option<u32>,
    /// When everything so far has been sent, and received.
    busy: [Time; 2],
}

impl Card {
    /// Returns false if the packet is dropped because too many are waiting.
    fn carry(&mut self, direction: usize, size: usize, now: Time, delay: &mut Duration) -> bool {
        *delay += self.delay;
        let Some(rate) = self.rate else { return true };
        let start = self.busy[direction].max(now);
        if start > now + 50 * MS {
            return false;
        }
        self.busy[direction] = start + Duration::from_secs(1) * size as u32 / rate;
        *delay += self.busy[direction] - now;
        true
    }
}

/// The last value tells whether it is registered.
type Client = (Session, PathId, NodeId, bool);

/// Does as little as possible. The real one is tested together with nodes elsewhere.
struct FakeRelay {
    key: Arc<SecretKey>,
    listener: Listener,
    clients: HashMap<Remote, Client>,
    /// Which nodes had these connections before.
    previous: HashMap<Remote, RelayAddress>,
    outgoing: VecDeque<(Remote, Vec<u8>)>,
    refuse: bool,
    /// The one that has not expired.
    credential: Vec<u8>,
    /// Further addresses, each with the session, its address, and where it leads.
    ways: HashMap<RelayAddress, (u64, RelayAddress, Remote)>,
    /// What nodes are told. Nothing is dropped.
    limit: Option<control::Limit>,
    /// Packets for other nodes arrive there.
    passes_on: bool,
    handshakes: usize,
    lookups: usize,
    /// Nodes at the other relay, if they exchange packets, and packets for that one.
    elsewhere: Vec<(NodeId, RelayAddress)>,
    across: Vec<Vec<u8>>,
}

impl FakeRelay {
    fn new(key: Arc<SecretKey>) -> Self {
        Self::with_features(key, &[control::feature::WAYS])
    }

    fn with_features(key: Arc<SecretKey>, features: &[u8]) -> Self {
        let config = handshake::Config::new(key.clone(), Purpose::Relay, RELAY_PROTOCOL);
        let config = config.unwrap().with_params(&control::feature::encode(features)).unwrap();
        let accept = Arc::new(|_, _: &NodeId, _: &[u8]| Decision::Accept(Standing::Idle));
        let listener = Listener::new(config, Limits::default(), accept).unwrap();
        Self {
            key,
            listener,
            clients: HashMap::new(),
            previous: HashMap::new(),
            outgoing: VecDeque::new(),
            refuse: false,
            credential: Vec::new(),
            ways: HashMap::new(),
            limit: None,
            passes_on: true,
            handshakes: 0,
            lookups: 0,
            elsewhere: Vec::new(),
            across: Vec::new(),
        }
    }

    /// Sends a packet to a node here or to the other relay.
    fn pass_on(&mut self, to: RelayAddress, packet: &[u8]) {
        match self.registered(to) {
            Some(to) => self.outgoing.push_back((to, packet.to_vec())),
            None => self.across.push(packet.to_vec()),
        }
    }

    fn nodes(&self) -> Vec<(NodeId, RelayAddress)> {
        self.clients.values().filter(|c| c.3).map(|c| (c.2, self.address(&c.2))).collect()
    }

    fn address(&self, node: &NodeId) -> RelayAddress {
        let rest = node.as_bytes()[..5].try_into().unwrap();
        RelayAddress::new((&self.key.node_id()).into(), rest)
    }

    fn registered(&self, address: RelayAddress) -> Option<Remote> {
        if let Some((id, _, remote)) = self.ways.get(&address) {
            return self.clients.values().any(|c| c.0.local_id() == *id).then_some(*remote);
        }
        let mut all = self.clients.iter();
        all.find(|(_, c)| c.3 && self.address(&c.2) == address).map(|(r, _)| *r)
    }

    fn receive(&mut self, from: Remote, packet: &[u8], now: Time) {
        if let Ok(r) = Relayed::decode(packet) {
            let mut sender = self.clients.get(&from).filter(|c| c.3).map(|c| self.address(&c.2));
            let mut ways = self.ways.iter();
            if let Some((extra, (_, base, _))) = ways.find(|(_, w)| w.2 == from) {
                sender = Some(if r.source == *extra { *extra } else { *base });
            }
            if self.passes_on && sender.or(self.previous.get(&from).copied()) == Some(r.source) {
                self.pass_on(r.destination, packet);
            }
            return;
        }
        if let Some(id) = destination(packet) {
            let mut all = self.clients.iter_mut();
            let Some((home, c)) = all.find(|(_, c)| c.0.local_id() == id) else {
                self.outgoing.extend(reset(&self.key, packet).map(|p| (from, p)));
                return;
            };
            let home = *home;
            let Ok(received) = c.0.open(packet, now) else { return };
            match received.event {
                Event::Data(data) => match ToRelay::decode(&data).unwrap().unwrap() {
                    ToRelay::Pong { nonce } if home != from && nonce == id => {
                        // The node has moved.
                        let client = self.clients.remove(&home).unwrap();
                        if !home.is_udp() {
                            self.previous.insert(home, self.address(&client.2));
                        }
                        self.clients.insert(from, client);
                    }
                    msg => {
                        let padding = control::padding_for(packet.len());
                        self.on_message(home, from, msg, now);
                        if home != from {
                            let c = self.clients.get_mut(&home).unwrap();
                            let check = FromRelay::Ping { nonce: id, padding }.encode();
                            self.outgoing.push_back((from, c.0.seal(c.1, &check, now).unwrap()));
                        }
                    }
                },
                Event::Closed(_) => drop(self.clients.remove(&home)),
                _ => {}
            }
            return;
        }
        if let Some(a) = self.listener.receive(from, packet, now) {
            let (mut session, peer) = (a.established.session, a.established.peer);
            self.handshakes += 1;
            let path = session.open_path().unwrap();
            self.clients.insert(from, (session, path, peer, false));
        }
    }

    fn on_message(&mut self, from: Remote, seen: Remote, msg: ToRelay, now: Time) {
        let transport = if seen.is_udp() { Transport::Udp } else { Transport::Tcp };
        let observed = Candidate { transport, addr: seen.addr().unwrap() };
        let answer = match msg {
            ToRelay::Register { request, .. } if self.refuse => {
                FromRelay::Refused { request, reason: Refusal::NotAllowed }
            }
            ToRelay::Upload { request, data, .. } if data != self.credential => {
                FromRelay::Refused { request, reason: Refusal::CredentialExpired }
            }
            ToRelay::Register { request, .. } | ToRelay::Upload { request, .. } => {
                let peer = self.clients[&from].2;
                // The node has reconnected.
                let old = |r: &Remote, c: &mut Client| *r != from && c.2 == peer && c.3;
                for (r, mut c) in self.clients.extract_if(old) {
                    c.0.close(control::close::REPLACED);
                    self.outgoing.push_back((r, c.0.poll(c.1, now).unwrap().unwrap()));
                }
                self.clients.get_mut(&from).unwrap().3 = true;
                let address = self.address(&peer);
                let limit = self.limit;
                FromRelay::Registered { request, address, observed, revocations: 0, limit }
            }
            ToRelay::Lookup { request, node, .. } => {
                self.lookups += 1;
                let address = self.address(&node);
                let there = || self.elsewhere.iter().find(|(n, _)| *n == node).map(|(_, a)| *a);
                let address = self.registered(address).map(|_| address).or_else(there);
                FromRelay::Found { request, address }
            }
            ToRelay::Ping { nonce, .. } => FromRelay::Pong { nonce, observed },
            ToRelay::Attach { way, address, token } => {
                assert!(from != seen && seen.is_udp());
                let expected = u64::from(observed.addr.port()) + 7;
                let extra = RelayAddress(address.0.wrapping_add(way.into()));
                let c = self.clients.get_mut(&from).unwrap();
                let answer = match token == expected {
                    true => {
                        self.ways.retain(|_, w| w.2 != seen);
                        self.ways.insert(extra, (c.0.local_id(), address, seen));
                        FromRelay::Attached { way, address, extra }
                    }
                    false => FromRelay::Challenge { way, token: expected },
                };
                let answer = c.0.seal(c.1, &answer.encode(), now).unwrap();
                return self.outgoing.push_back((seen, answer));
            }
            ToRelay::Detach { way } => {
                let c = &self.clients[&from];
                let extra = RelayAddress(self.address(&c.2).0.wrapping_add(way.into()));
                self.ways.remove(&extra);
                return;
            }
            _ => return,
        };
        let c = self.clients.get_mut(&from).unwrap();
        self.outgoing.push_back((from, c.0.seal(c.1, &answer.encode(), now).unwrap()));
    }

    fn poll(&mut self, now: Time) -> Option<(Remote, Vec<u8>)> {
        if let Some(p) = self.outgoing.pop_front().or_else(|| self.listener.poll(now)) {
            return Some(p);
        }
        self.clients.iter_mut().find_map(|(r, c)| Some((*r, c.0.poll(c.1, now).unwrap()?)))
    }
}

struct Rng(u64);

impl Rng {
    /// splitmix64
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

struct World {
    now: Time,
    rng: Rng,
    nodes: Vec<Engine>,
    relay: FakeRelay,
    relay_up: bool,
    second: FakeRelay,
    second_up: bool,
    /// The two relays exchange packets.
    peered: bool,
    queue: BTreeMap<(Time, u64), (usize, Remote, Vec<u8>)>,
    sequence: u64,
    /// Percent of datagrams.
    loss: u64,
    udp_to_relay: bool,
    /// Larger datagrams to and from the relay are lost.
    max_to_relay: usize,
    /// Without it, only WebSocket connections reach the relay.
    tcp_to_relay: bool,
    /// Such connections can be made, but nothing arrives.
    tcp_is_silent: bool,
    silent: HashSet<u64>,
    /// How long it takes to make one to the relay.
    tcp_setup: Duration,
    opening: Vec<(Time, usize, Owner, SocketAddr)>,
    /// The relay accepts connections and ends them at once.
    hangs_up: bool,
    websockets: usize,
    websocket_to_relay: bool,
    /// Attempts to use the proxy.
    by_proxy: usize,
    /// Datagrams sent to the relay, whether they arrive or not.
    datagrams: usize,
    /// The same from other ports than usual.
    scouts: usize,
    relay_addrs: Vec<SocketAddr>,
    /// TCP connections with the relay that have no session, and since when.
    idle: BTreeMap<u64, Time>,
    udp_direct: bool,
    resolvable: bool,
    resolve_delay: Duration,
    /// Resolvers that have not answered yet: when they do, for which node and relay.
    resolving: Vec<(Time, usize, u64)>,
    proxy_works: bool,
    /// Connections through the proxy.
    proxied: HashSet<u64>,
    resolved: usize,
    /// Datagrams between these nodes, in this direction, are lost.
    broken: HashSet<(usize, usize)>,
    /// Larger datagrams between nodes are lost.
    max_direct: usize,
    /// Nodes that sent something to others without the relay.
    revealed: HashSet<usize>,
    nats: Vec<Nat>,
    /// The same ones for TCP, where a node has other ports.
    tcp_nats: Vec<Nat>,
    /// The public addresses of both sides of connections that both have made.
    punched: HashMap<u64, [SocketAddr; 2]>,
    /// Until when nodes try to connect: which, for what, from where and where to.
    punching: Vec<(Time, usize, Owner, SocketAddr, SocketAddr)>,
    /// The connections of nodes for which this has worked.
    got_through: Vec<(usize, Owner, Remote)>,
    /// Whether TCP can get through at all in this way.
    tcp_punch: bool,
    /// How often a node wanted to know its port.
    ports: u16,
    /// The NAT each node is behind.
    behind: HashMap<usize, usize>,
    /// Nodes with several network interfaces, starting with the usual one.
    cards: HashMap<usize, Vec<Card>>,
    sockets: u32,
    /// Who has each TCP connection, and with whom.
    tcp: BTreeMap<u64, (usize, usize)>,
    tcp_direct: bool,
    connections: u64,
    tcp_delay: Duration,
    /// Between a node and the relay.
    relay_delay: Duration,
    busy: bool,
    /// Also busy.
    busy_link: Option<Remote>,
    delivered: usize,
}

fn options(key: Arc<SecretKey>, relays: Vec<(RelayAddr, Vec<Access>)>) -> Options {
    Options {
        key,
        protocols: vec![PROTOCOL.to_vec()],
        filter: Arc::new(|_, _| true),
        relays,
        guests: false,
        proxy: None,
        relay_only: false,
        settings: Settings::default(),
        codes: Codes::default(),
    }
}

impl World {
    /// Nodes that use the relay and cannot reach each other directly.
    fn new(nodes: usize, seed: u64) -> Self {
        let mut w = Self::without_relay(0, seed);
        w.udp_direct = false;
        for _ in 0..nodes {
            let relay = (w.relay_addr(), vec![Access::Listed]);
            w.add(options(new_key(), vec![relay]));
        }
        w
    }

    fn without_relay(nodes: usize, seed: u64) -> Self {
        let mut w = Self {
            now: START,
            rng: Rng(seed),
            nodes: Vec::new(),
            relay: FakeRelay::new(new_key()),
            relay_up: true,
            second: FakeRelay::new(new_key()),
            second_up: true,
            peered: false,
            queue: BTreeMap::new(),
            sequence: 0,
            loss: 0,
            udp_to_relay: true,
            max_to_relay: usize::MAX,
            tcp_to_relay: true,
            tcp_is_silent: false,
            silent: HashSet::new(),
            tcp_setup: Duration::ZERO,
            opening: Vec::new(),
            hangs_up: false,
            websockets: 0,
            websocket_to_relay: true,
            by_proxy: 0,
            datagrams: 0,
            scouts: 0,
            relay_addrs: vec![addr(RELAY)],
            idle: BTreeMap::new(),
            udp_direct: true,
            resolvable: true,
            resolve_delay: Duration::ZERO,
            resolving: Vec::new(),
            proxy_works: true,
            proxied: HashSet::new(),
            resolved: 0,
            broken: HashSet::new(),
            max_direct: usize::MAX,
            revealed: HashSet::new(),
            nats: Vec::new(),
            tcp_nats: Vec::new(),
            punched: HashMap::new(),
            punching: Vec::new(),
            got_through: Vec::new(),
            tcp_punch: false,
            ports: 0,
            behind: HashMap::new(),
            cards: HashMap::new(),
            sockets: 0,
            tcp: BTreeMap::new(),
            tcp_direct: true,
            connections: 0,
            tcp_delay: 12 * MS,
            relay_delay: 10 * MS,
            busy: false,
            busy_link: None,
            delivered: 0,
        };
        for _ in 0..nodes {
            w.add(options(new_key(), vec![]));
        }
        w
    }

    fn add(&mut self, options: Options) -> usize {
        self.nodes.push(Engine::new(options, self.now).unwrap());
        self.nodes.len() - 1
    }

    fn relay_addr(&self) -> RelayAddr {
        RelayAddr::new(self.relay.key.node_id(), "relay.test:1")
    }

    fn second_addr(&self) -> RelayAddr {
        RelayAddr::new(self.second.key.node_id(), "second.test:1")
    }

    fn id(&self, node: usize) -> NodeId {
        self.nodes[node].node_id()
    }

    /// Only the ID, so that the relay has to help.
    fn by_relay(&self, node: usize) -> NodeAddr {
        self.id(node).into()
    }

    fn direct(&self, node: usize) -> NodeAddr {
        NodeAddr::new(self.id(node)).with_direct(addr(node))
    }

    /// Adds a NAT with nodes behind it, which use the relay.
    fn add_nat(&mut self, kind: NatKind, nodes: usize) -> Vec<usize> {
        self.nats.push(Nat::new(kind));
        self.tcp_nats.push(Nat::new(kind));
        let nat = self.nats.len() - 1;
        let add = |_| {
            let relay = (self.relay_addr(), vec![Access::Listed]);
            let n = self.add(options(new_key(), vec![relay]));
            self.behind.insert(n, nat);
            let local = Candidate { transport: Transport::Udp, addr: self.private(n) };
            self.nodes[n].set_local(vec![local], self.now);
            n
        };
        (0..nodes).map(add).collect()
    }

    /// The address of a node as it knows it.
    fn private(&self, node: usize) -> SocketAddr {
        match self.behind.get(&node) {
            // Different networks use the same addresses.
            Some(nat) => {
                let same = self.behind.iter().filter(|(n, m)| **n < node && *m == nat).count();
                ([192, 168, 0, 2 + same as u8], 1).into()
            }
            None => addr(node),
        }
    }

    /// Which node gets a datagram, and where it seems to come from.
    fn route(&mut self, from: usize, to: SocketAddr) -> Option<(usize, SocketAddr)> {
        let (source, nat) = (self.private(from), self.behind.get(&from).copied());
        if let Some(nat) = nat {
            let neighbours: Vec<_> =
                self.behind.iter().filter(|(_, n)| **n == nat).map(|(n, _)| *n).collect();
            if let Some(n) = neighbours.into_iter().find(|n| self.private(*n) == to) {
                return Some((n, source));
            }
        }
        let source = nat.map_or(source, |nat| self.nats[nat].outgoing(nat, from, to));
        if let Some(n) = index(to).filter(|n| !self.behind.contains_key(n)) {
            return (is_relay(n) || n < self.nodes.len()).then_some((n, source));
        }
        let nat = Nat::find(to.ip()).filter(|n| Some(*n) != nat)?;
        let node = self.nats[nat].incoming(to, source)?;
        // Others than the simulated nodes may have a port.
        (node < self.nodes.len()).then_some((node, source))
    }

    fn finish_resolving(&mut self) {
        let now = self.now;
        let found = if self.resolvable { self.relay_addrs.clone() } else { vec![] };
        for (_, n, relay) in self.resolving.extract_if(.., |r| now >= r.0) {
            self.nodes[n].on_resolved(relay, found.clone(), now);
        }
    }

    fn connect_tcp(&mut self, node: usize, owner: Owner, to: SocketAddr) {
        if !self.tcp_setup.is_zero() && to == addr(RELAY) {
            return self.opening.push((self.now + self.tcp_setup, node, owner, to));
        }
        self.finish_tcp(node, owner, to);
    }

    fn finish_tcp(&mut self, node: usize, owner: Owner, to: SocketAddr) {
        let to_relay = [addr(RELAY), proxy_addr()].contains(&to);
        let peer = (0..=RELAY).find(|n| tcp_addr(*n) == to || *n == RELAY && to_relay);
        let blocked = |peer| match peer {
            RELAY => !self.relay_up,
            _ => !self.tcp_direct,
        };
        let Some(peer) = peer.filter(|p| !blocked(*p)) else {
            return self.nodes[node].on_tcp_failed(owner, self.now);
        };
        self.connections += 1;
        let connection = self.connections;
        if to == proxy_addr() {
            self.proxied.insert(connection);
        }
        let remote = Remote::Stream { addr: to, connection };
        if !self.nodes[node].on_tcp_connected(owner, remote, self.now) {
            assert_ne!(peer, RELAY);
            return;
        }
        self.tcp.insert(connection, (node, peer));
        if peer == RELAY && self.hangs_up {
            self.end_tcp(connection, None);
        }
        if peer != RELAY {
            let from = Remote::Stream { addr: addr(node), connection };
            assert!(self.nodes[peer].on_tcp_accepted(from, self.now));
        }
    }

    /// The source of what a node sends from a TCP port.
    fn tcp_source(&mut self, node: usize, port: u16, to: SocketAddr) -> SocketAddr {
        match self.behind.get(&node) {
            Some(nat) => self.tcp_nats[*nat].outgoing(*nat, port.into(), to),
            None => (addr(node).ip(), port).into(),
        }
    }

    fn open_port(&mut self, node: usize, to: SocketAddr, packet: Vec<u8>) {
        if to != addr(RELAY) || !self.relay_up || !self.tcp_to_relay {
            return;
        }
        self.ports += 1;
        let port = 30_000 + self.ports;
        let local = (self.private(node).ip(), port).into();
        self.nodes[node].on_port_opened(local);
        let from = Remote::Stream { addr: self.tcp_source(node, port, to), connection: 0 };
        self.sequence += 1;
        self.queue.insert((self.now + self.tcp_delay, self.sequence), (RELAY, from, packet));
    }

    /// Connects two nodes if both try it at the same time.
    fn punch(&mut self, node: usize, owner: Owner, local: SocketAddr, to: SocketAddr) {
        let now = self.now;
        self.punching.retain(|p| now < p.0);
        let from = self.tcp_source(node, local.port(), to);
        let other = self.punching.iter().position(|p| (p.3, p.4) == (to, from));
        let Some(other) = other.filter(|_| self.tcp_punch) else {
            return self.punching.push((now + PUNCH_TIME, node, owner, from, to));
        };
        let (_, peer, theirs, ..) = self.punching.remove(other);
        self.connections += 1;
        let connection = self.connections;
        self.tcp.insert(connection, (node, peer));
        self.punched.insert(connection, [from, to]);
        for (n, owner, addr) in [(node, owner, to), (peer, theirs, from)] {
            self.got_through.push((n, owner, Remote::Stream { addr, connection }));
        }
    }

    fn finish_punching(&mut self) {
        for (n, owner, remote) in std::mem::take(&mut self.got_through) {
            let Remote::Stream { connection, .. } = remote else { panic!("{remote} is not TCP") };
            if !self.nodes[n].on_tcp_connected(owner, remote, self.now) {
                self.end_tcp(connection, Some(n));
            }
        }
    }

    /// The address that a node knows for its connection to the relay.
    fn relay_side(&self, connection: u64) -> SocketAddr {
        if self.proxied.contains(&connection) { proxy_addr() } else { addr(RELAY) }
    }

    /// Ends a TCP connection for everyone but the node that closed it.
    fn end_tcp(&mut self, connection: u64, closed_by: Option<usize>) {
        let Some((a, b)) = self.tcp.remove(&connection) else { return };
        let far = if b == RELAY { self.relay_side(connection) } else { tcp_addr(b) };
        let [near, far] = self.punched.remove(&connection).unwrap_or([addr(a), far]);
        for (n, other) in [(a, far), (b, near)] {
            if n != RELAY && Some(n) != closed_by {
                let remote = Remote::Stream { addr: other, connection };
                self.nodes[n].on_disconnected(&remote, self.now);
            }
        }
    }

    /// As the real relay does.
    fn close_idle_tcp(&mut self) {
        let to_relay = self.tcp.iter().filter(|(_, (_, b))| *b == RELAY);
        let idle = to_relay.filter(|(connection, (a, _))| {
            let remote = Remote::Stream { addr: addr(*a), connection: **connection };
            !self.relay.clients.contains_key(&remote)
        });
        let idle: Vec<_> = idle.map(|(c, _)| *c).collect();
        self.idle.retain(|c, _| idle.contains(c));
        for c in idle {
            if self.now >= *self.idle.entry(c).or_insert(self.now) + 10 * SECOND {
                self.end_tcp(c, None);
            }
        }
    }

    fn restart_relay(&mut self) {
        self.relay = FakeRelay::new(self.relay.key.clone());
        let all: Vec<_> = self.tcp.iter().filter(|(_, (_, b))| *b == RELAY).collect();
        for connection in all.into_iter().map(|(c, _)| *c).collect::<Vec<_>>() {
            self.end_tcp(connection, None);
        }
    }

    fn send(&mut self, from: usize, to: Remote, packet: Vec<u8>) {
        let mut delay = Duration::ZERO;
        let (receiver, source) = match to {
            Remote::Udp(a) | Remote::UdpFrom { addr: a, .. } => {
                if !is_relay(from) && ![addr(RELAY), addr(RELAY_2)].contains(&a) {
                    self.revealed.insert(from);
                }
                self.datagrams += usize::from(a == addr(RELAY));
                let route = match self.cards.is_empty() {
                    true => self.route(from, a).map(|(to, source)| (to, Remote::Udp(source))),
                    false => {
                        self.route_between_cards(from, to.socket(), a, packet.len(), &mut delay)
                    }
                };
                let Some((to, source)) = route else { return };
                let relayed = is_relay(from) || is_relay(to);
                let open = if relayed { self.udp_to_relay } else { self.udp_direct };
                let max = if relayed { self.max_to_relay } else { self.max_direct };
                let open = open && !self.broken.contains(&(from, to)) && packet.len() <= max;
                if !open || self.rng.below(100) < self.loss {
                    return;
                }
                (to, source)
            }
            Remote::Stream { connection, .. } => {
                let Some((a, b)) = self.tcp.get(&connection).copied() else { return };
                if self.silent.contains(&connection) {
                    return;
                }
                let to = if from == a { b } else { a };
                // The side that made the connection knows the port of the other.
                let punched = self.punched.get(&connection);
                let source = match from == b {
                    is_b if let Some(p) = punched => p[usize::from(is_b)],
                    true if b == RELAY => self.relay_side(connection),
                    true => tcp_addr(b),
                    false => addr(from),
                };
                (to, Remote::Stream { addr: source, connection })
            }
            Remote::Relayed { .. } => panic!("relayed packets must be wrapped"),
        };
        delay += match to {
            Remote::Stream { .. } => self.tcp_delay,
            _ if is_relay(from) || is_relay(receiver) => {
                self.relay_delay + MS * self.rng.below(3) as u32
            }
            _ => MS * (10 + self.rng.below(3) as u32),
        };
        self.sequence += 1;
        self.queue.insert((self.now + delay, self.sequence), (receiver, source, packet));
    }

    fn send_from_new_port(&mut self, node: usize, to: Remote, packet: Vec<u8>) {
        let relay = to.addr().and_then(index).filter(|n| is_relay(*n)).unwrap();
        let cards = self.cards.get(&node);
        let used = |c: &&Card| c.up && (to.socket().is_none() || c.socket == to.socket());
        let card = cards.map(|c| c.iter().find(used).cloned());
        if card.as_ref().is_some_and(|c| c.as_ref().is_none_or(|c| c.silent)) {
            return;
        }
        let nat = match card.flatten() {
            Some(c) => c.nat,
            None => self.behind.get(&node).copied(),
        };
        // Nobody gets answers there.
        let nobody = usize::MAX / 2 + self.scouts * 10 + packet.len() % 10;
        let port = 20_000 + self.sequence as u16 % 10_000;
        let source = match nat {
            Some(nat) => self.nats[nat].outgoing(nat, nobody + self.sequence as usize, addr(relay)),
            None => (addr(node).ip(), port).into(),
        };
        self.sequence += 1;
        if self.udp_to_relay
            && !self.broken.contains(&(node, relay))
            && self.rng.below(100) >= self.loss
        {
            let at = self.now + self.relay_delay;
            self.queue.insert((at, self.sequence), (relay, Remote::Udp(source), packet));
        }
    }

    /// Everything that happens now, then waits for the next event.
    fn step(&mut self) {
        self.close_idle_tcp();
        self.finish_resolving();
        self.finish_punching();
        let now = self.now;
        for (_, node, owner, to) in self.opening.extract_if(.., |o| now >= o.0).collect::<Vec<_>>()
        {
            self.finish_tcp(node, owner, to);
        }
        for n in 0..self.nodes.len() {
            while let Some(task) = self.nodes[n].next_task() {
                match task {
                    Task::Resolve(relay) => {
                        if self.nodes[n].relay_hosts(relay) == ["second.test:1"] {
                            self.nodes[n].on_resolved(relay, vec![addr(RELAY_2)], now);
                            continue;
                        }
                        assert_eq!(self.nodes[n].relay_hosts(relay), ["relay.test:1"]);
                        self.resolved += 1;
                        self.resolving.push((now + self.resolve_delay, n, relay));
                        self.finish_resolving();
                    }
                    Task::ConnectTcp(owner, a) => {
                        if a == addr(RELAY) && self.tcp_is_silent {
                            self.silent.insert(self.connections + 1);
                        }
                        match a != addr(RELAY) || self.tcp_to_relay {
                            true => self.connect_tcp(n, owner, a),
                            false => self.nodes[n].on_tcp_failed(owner, self.now),
                        }
                    }
                    Task::ConnectWebSocket(owner, a) => {
                        self.websockets += 1;
                        match self.websocket_to_relay {
                            true => self.connect_tcp(n, owner, a),
                            false => self.nodes[n].on_tcp_failed(owner, self.now),
                        }
                    }
                    Task::OpenPort(to, packet) => self.open_port(n, to, packet),
                    Task::Punch(owner, local, to) => self.punch(n, owner, local, to),
                    Task::SendFromNewPorts(to, packets) => {
                        self.scouts += packets.len();
                        packets.into_iter().for_each(|p| self.send_from_new_port(n, to, p));
                    }
                    Task::ConnectByProxy(owner, _, host) => {
                        assert_eq!(host, "relay.test:1");
                        self.by_proxy += 1;
                        match self.proxy_works {
                            true => self.finish_tcp(n, owner, proxy_addr()),
                            false => self.nodes[n].on_tcp_failed(owner, self.now),
                        }
                    }
                }
            }
            let (busy, link) = (self.busy, self.busy_link);
            while let Some((to, p)) = self.nodes[n].poll(self.now, |to| !busy && Some(*to) != link)
            {
                self.send(n, to, p);
            }
            for r in self.nodes[n].take_unused() {
                let Remote::Stream { connection, .. } = r else { panic!("{r} is not TCP") };
                assert!(self.tcp.contains_key(&connection));
                self.end_tcp(connection, Some(n));
            }
        }
        self.connect_relays();
        while let Some((to, p)) = self.relay.poll(self.now) {
            self.send(RELAY, to, p);
        }
        while let Some((to, p)) = self.second.poll(self.now) {
            self.send(RELAY_2, to, p);
        }
        let next = self.nodes.iter().map(Engine::next_wakeup).min().unwrap();
        let packet = self.queue.keys().next().map_or(Time::MAX, |k| k.0);
        if next <= self.now {
            for n in &self.nodes {
                eprintln!(
                    "now {:?} relays {:?} listener {:?} peers {:?} timer {:?} ready {} out {}",
                    self.now,
                    n.relays.values().map(|h| h.relay.next_wakeup()).collect::<Vec<_>>(),
                    n.listener.as_ref().and_then(Listener::next_wakeup),
                    n.peers_due,
                    n.timers.first(),
                    n.ready.len(),
                    n.outgoing.len()
                );
            }
            panic!("not finished");
        }
        // The relay's own timers do not matter here.
        self.now = next.min(packet).min(self.now + 20 * MS);
        while let Some(e) = self.queue.first_entry().filter(|e| e.key().0 <= self.now) {
            let (to, from, packet) = e.remove();
            self.delivered += 1;
            if to == RELAY_2 {
                if self.second_up {
                    self.second.receive(from, &packet, self.now);
                }
            } else if to != RELAY {
                self.nodes[to].receive(from, &packet, self.now);
            } else if self.relay_up {
                self.relay.receive(from, &packet, self.now);
            }
        }
    }

    fn connect_relays(&mut self) {
        let works = self.peered && self.relay_up && self.second_up;
        let relays = [&mut self.relay, &mut self.second];
        let packets = relays.map(|r| std::mem::take(&mut r.across));
        let nodes = [&self.relay, &self.second].map(|r| if works { r.nodes() } else { vec![] });
        [self.second.elsewhere, self.relay.elsewhere] = nodes;
        let [to_second, to_first] = packets.map(|p| if works { p } else { Vec::new() });
        for (relay, packets) in [(&mut self.relay, to_first), (&mut self.second, to_second)] {
            for p in packets {
                let to = Relayed::decode(&p).unwrap().destination;
                if to.relay() == (&relay.key.node_id()).into() {
                    relay.pass_on(to, &p);
                }
            }
        }
    }

    fn run(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            self.step();
        }
    }

    /// Until there is a result, but at most for the given time.
    fn wait<T>(&mut self, time: Duration, mut f: impl FnMut(&mut Self) -> Option<T>) -> T {
        let end = self.now + time;
        loop {
            if let Some(out) = f(self) {
                return out;
            }
            assert!(self.now < end, "nothing happened for {time:?}");
            self.step();
        }
    }

    fn connect(&mut self, from: usize, to: NodeAddr) -> Result<ConnectionId, ConnectError> {
        self.nodes[from].connect(to.clone(), PROTOCOL, self.now)?;
        self.wait(20 * SECOND, |w| w.nodes[from].poll_connect(to.node, PROTOCOL, Waker::noop()))
    }

    fn accept(&mut self, node: usize) -> ConnectionId {
        self.wait(5 * SECOND, |w| w.nodes[node].accept(Waker::noop())).unwrap()
    }

    fn release(&mut self, (node, id): (usize, ConnectionId)) {
        self.nodes[node].release(id, self.now);
    }

    fn error(&mut self, (node, id): (usize, ConnectionId)) -> Option<ConnectionError> {
        self.nodes[node].with(id, |c| c.error())?
    }

    /// Sends data on a new stream, and calls a function after every step.
    fn transfer(
        &mut self,
        from: (usize, ConnectionId),
        to: (usize, ConnectionId),
        size: usize,
        mut f: impl FnMut(&mut Self, usize),
    ) {
        let w = Waker::noop();
        let data: Vec<u8> = (0..size as u32).map(|i| (i ^ i >> 8 ^ i >> 16) as u8).collect();
        let s = self.nodes[from.0].with(from.1, |c| c.open(w)).unwrap().unwrap();
        let (mut sent, mut received, mut accepted) = (0, Vec::new(), None);
        let mut progress = self.now;
        loop {
            while sent < size {
                match self.nodes[from.0].with(from.1, |c| c.write(s, &data[sent..], w)).unwrap() {
                    Ok(n) => sent += n,
                    Err(WriteError::Blocked) => break,
                    Err(e) => panic!("{e:?}"),
                }
                if sent == size {
                    self.nodes[from.0].with(from.1, |c| c.finish(s)).unwrap().unwrap();
                }
            }
            if accepted.is_none() {
                accepted = self.nodes[to.0].with(to.1, |c| c.accept(w)).unwrap().ok();
            }
            let mut buf = vec![0; 1 << 16];
            while let Some(s) = accepted {
                match self.nodes[to.0].with(to.1, |c| c.read(s, &mut buf, w)).unwrap() {
                    Ok(0) => {
                        assert!(received == data, "data is damaged");
                        return;
                    }
                    Ok(n) => {
                        received.extend_from_slice(&buf[..n]);
                        progress = self.now;
                    }
                    Err(ReadError::Blocked) => break,
                    Err(e) => panic!("{e:?}"),
                }
            }
            assert!(self.now < progress + 55 * SECOND, "stalled at {} bytes", received.len());
            f(self, received.len());
            self.step();
        }
    }

    /// Nothing may be left of connections after some time.
    fn assert_clean(&mut self) {
        self.run(25 * SECOND);
        for (i, n) in self.nodes.iter().enumerate() {
            assert!(n.connections.is_empty(), "node {i} has {} connections", n.connections.len());
            assert!(n.peers.is_empty() && n.peer_timers.is_empty(), "node {i} knows peers");
            assert!(lock(&n.resolvers).is_empty(), "node {i} has resolvers");
            assert!(n.timers.is_empty() && n.ready.is_empty() && n.blocked.is_empty());
        }
    }
}

#[test]
fn nodes_connect_directly() {
    let mut w = World::without_relay(2, 1);
    let a = w.connect(0, w.direct(1)).unwrap();
    assert!(w.now < START + 200 * MS, "took {:?}", w.now - START);
    let b = w.accept(1);
    assert_eq!(w.nodes[1].peer(b), Some(&(w.id(0), PROTOCOL.to_vec())));
    w.transfer((0, a), (1, b), 1 << 20, |_, _| {});
    w.transfer((1, b), (0, a), 1 << 20, |_, _| {});
    w.release((0, a));
    w.run(SECOND);
    assert_eq!(w.error((1, b)), Some(ConnectionError::ClosedByPeer(0)));
    w.release((1, b));
    w.assert_clean();
}

#[test]
fn nodes_connect_through_a_relay() {
    for (udp, limit) in [(true, 500 * MS), (false, 2500 * MS)] {
        let mut w = World::new(2, 2);
        w.udp_to_relay = udp;
        w.udp_direct = false;
        let a = w.connect(0, w.by_relay(1)).unwrap();
        assert!(w.now < START + limit, "took {:?}", w.now - START);
        assert_eq!(w.nodes[0].online_relays(), [w.relay_addr()]);
        assert_eq!(w.tcp.len(), if udp { 0 } else { 2 });
        let b = w.accept(1);
        w.transfer((0, a), (1, b), 1 << 20, |_, _| {});
        w.transfer((1, b), (0, a), 1 << 20, |_, _| {});
    }
}

#[test]
fn both_connect_at_the_same_time() {
    for seed in 0..40 {
        let mut w = World::new(2, seed);
        w.loss = seed % 4 * 5;
        let pause = MS * w.rng.below(500) as u32;
        w.run(pause);
        let ids = [w.id(0), w.id(1)];
        w.nodes[0].connect(ids[1].into(), PROTOCOL, w.now).unwrap();
        let pause = MS * w.rng.below(100) as u32;
        w.run(pause);
        w.nodes[1].connect(ids[0].into(), PROTOCOL, w.now).unwrap();
        let mut found = [None; 2];
        let [a, b] = w.wait(15 * SECOND, |w| {
            for n in 0..2 {
                let poll =
                    |w: &mut World| w.nodes[n].poll_connect(ids[1 - n], PROTOCOL, Waker::noop());
                found[n] = found[n].or_else(|| poll(w));
            }
            Some([found[0]?.unwrap(), found[1]?.unwrap()])
        });
        w.transfer((0, a), (1, b), 50_000, |_, _| {});
        w.transfer((1, b), (0, a), 50_000, |_, _| {});
        // There is no second connection.
        w.run(15 * SECOND);
        for n in &mut w.nodes {
            assert!(n.accept(Waker::noop()).is_none(), "seed {seed}");
            assert_eq!(n.connections.len(), 1, "seed {seed}");
        }
        w.release((0, a));
        w.release((1, b));
        w.loss = 0;
        w.assert_clean();
    }
}

#[test]
fn connections_survive_relay_restarts() {
    for udp in [true, false] {
        for seed in 0..5 {
            let mut w = World::new(2, seed);
            w.udp_to_relay = udp;
            w.loss = seed % 3;
            let a = w.connect(0, w.by_relay(1)).unwrap();
            let b = w.accept(1);
            let (mut restarts, mut last) = (0, (0, w.now));
            w.transfer((0, a), (1, b), 6 << 20, |w, received| {
                if received > last.0 {
                    last = (received, w.now);
                }
                assert!(w.now < last.1 + 3 * SECOND, "{udp} {seed} takes too long");
                if received > (restarts + 1) << 20 && restarts < 3 {
                    restarts += 1;
                    w.restart_relay();
                }
            });
            assert_eq!(restarts, 3);
        }
    }
}

#[test]
fn connections_survive_an_outage_of_the_relay() {
    for (udp, udp_afterwards) in [(true, true), (true, false), (false, true)] {
        let mut w = World::new(2, 3);
        w.udp_to_relay = udp;
        let a = w.connect(0, w.by_relay(1)).unwrap();
        let b = w.accept(1);
        let mut down_until = None;
        w.transfer((0, a), (1, b), 4 << 20, |w, received| {
            if received > 1 << 20 && down_until.is_none() {
                w.restart_relay();
                w.relay_up = false;
                w.udp_to_relay = udp_afterwards;
                down_until = Some(w.now + 20 * SECOND);
            }
            if down_until.is_some_and(|at| w.now > at) {
                w.relay_up = true;
            }
        });
        assert!(w.relay_up);
        match udp_afterwards {
            // TCP may have been faster at first.
            true => w.wait(60 * SECOND, |w| w.tcp.is_empty().then_some(())),
            false => assert!(!w.tcp.is_empty()),
        }
    }
}

#[test]
fn a_restarted_peer_replaces_its_connection() {
    for seed in 0..10 {
        let mut w = World::new(1, seed);
        let key = new_key();
        let relay = (w.relay_addr(), vec![Access::Listed]);
        w.add(options(key.clone(), vec![relay.clone()]));
        let old = w.connect(1, w.by_relay(0)).unwrap();
        let a = w.accept(0);
        w.transfer((1, old), (0, a), 1000, |_, _| {});
        w.nodes[1] = Engine::new(options(key, vec![relay]), w.now).unwrap();
        let new = w.connect(1, w.by_relay(0)).unwrap();
        let b = w.accept(0);
        assert_eq!(w.error((0, a)), Some(ConnectionError::Reset), "seed {seed}");
        w.transfer((1, new), (0, b), 1000, |_, _| {});
    }
}

#[test]
fn a_lost_peer_is_noticed_when_it_returns() {
    let mut w = World::without_relay(1, 4);
    let key = new_key();
    w.add(options(key.clone(), vec![]));
    let a = w.connect(0, w.direct(1)).unwrap();
    let b = w.accept(1);
    w.transfer((0, a), (1, b), 1000, |_, _| {});
    w.nodes[1] = Engine::new(options(key, vec![]), w.now).unwrap();
    // At the latest with the next keep-alive.
    w.wait(21 * SECOND, |w| w.error((0, a)));
    assert_eq!(w.error((0, a)), Some(ConnectionError::Reset));
    // Connecting again works while the old connection is still in use.
    let new = w.connect(0, w.direct(1)).unwrap();
    assert_ne!(a, new);
}

#[test]
fn unwanted_connections_are_refused() {
    let mut w = World::without_relay(1, 5);
    let stranger = w.id(0);
    let filter = Arc::new(move |peer: &NodeId, _: &[u8]| *peer != stranger);
    w.add(Options { filter, ..options(new_key(), vec![]) });
    // Accepts nothing.
    w.add(Options { protocols: vec![], ..options(new_key(), vec![]) });
    for n in [1, 2] {
        assert_eq!(w.connect(0, w.direct(n)), Err(ConnectError::TimedOut));
    }
    let to = w.direct(1);
    w.nodes[2].connect(to.clone(), b"other", w.now).unwrap();
    let result = w.wait(20 * SECOND, |w| w.nodes[2].poll_connect(to.node, b"other", Waker::noop()));
    assert_eq!(result, Err(ConnectError::TimedOut));
    assert!(w.nodes[1].accept(Waker::noop()).is_none());
    // Those that only connect can do that.
    w.connect(2, w.direct(1)).unwrap();
}

#[test]
fn impossible_connections_fail_at_once() {
    let mut w = World::without_relay(2, 6);
    let e = &mut w.nodes[0];
    let own = e.node_id().into();
    assert_eq!(e.connect(own, PROTOCOL, START), Err(ConnectError::OwnAddress));
    let other: NodeAddr = w.id(1).into();
    let e = &mut w.nodes[0];
    assert_eq!(e.connect(other.clone(), PROTOCOL, START), Err(ConnectError::NoAddress));
    for bad in [vec![], vec![1; 256]] {
        assert_eq!(e.connect(other.clone(), &bad, START), Err(ConnectError::InvalidProtocol));
    }
    e.close(0, START);
    assert_eq!(e.connect(other.clone(), PROTOCOL, START), Err(ConnectError::Closed));
    assert_eq!(e.accept(Waker::noop()), Some(Err(ConnectError::Closed)));
    assert_eq!(
        e.poll_connect(other.node, PROTOCOL, Waker::noop()),
        Some(Err(ConnectError::Closed))
    );
}

#[test]
fn offline_nodes_time_out_and_can_come_later() {
    let mut w = World::new(1, 7);
    let key = new_key();
    let to: NodeAddr = key.node_id().into();
    let started = w.now;
    assert_eq!(w.connect(0, to.clone()), Err(ConnectError::TimedOut));
    assert!(w.now >= started + CONNECT_TIMEOUT && w.now < started + CONNECT_TIMEOUT + SECOND);
    let lookups = w.relay.lookups;
    w.assert_clean();
    assert_eq!(w.relay.lookups, lookups, "nobody is waiting any more");
    // Found soon after it appears.
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    w.run(5 * SECOND);
    let relay = (w.relay_addr(), vec![Access::Listed]);
    w.add(options(key, vec![relay]));
    w.wait(2 * SECOND, |w| w.nodes[0].poll_connect(to.node, PROTOCOL, Waker::noop())).unwrap();
}

#[test]
fn other_ways_are_tried() {
    // The first address is wrong, the second one leads to another node.
    let mut w = World::new(4, 8);
    let right = w.direct(3).with_direct(nowhere()).with_direct(addr(0));
    assert_eq!(right.direct.first(), Some(&nowhere()));
    w.udp_to_relay = false;
    w.relay_up = false;
    w.udp_direct = true;
    let started = w.now;
    w.connect(1, right.clone()).unwrap();
    let took = w.now - started;
    assert!((SECOND..2 * SECOND).contains(&took), "took {took:?}");
    // With a relay that does not work.
    w.connect(2, right.with_relay(w.relay_addr())).unwrap();
}

#[test]
fn calls_share_one_connection() {
    let mut w = World::without_relay(2, 9);
    let to = w.direct(1);
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    let first = w.connect(0, to.clone()).unwrap();
    let poll = |w: &mut World| w.nodes[0].poll_connect(to.node, PROTOCOL, Waker::noop());
    assert_eq!(poll(&mut w), Some(Ok(first)));
    assert_eq!(w.connect(0, to.clone()), Ok(first));
    let b = w.accept(1);
    assert_eq!(w.connect(1, w.direct(0)), Ok(b));
    for _ in 0..3 {
        assert_eq!(w.error((0, first)), None);
        w.release((0, first));
    }
    // It can still be used again at this moment.
    assert_eq!(w.connect(0, to.clone()), Ok(first));
    w.release((0, first));
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    w.run(SECOND);
    assert_eq!(poll(&mut w), Some(Ok(first)));
    w.release((0, first));
    w.step();
    assert_eq!(w.error((0, first)), Some(ConnectionError::Closed));
    // A new one replaces the closed one.
    let second = w.connect(0, to).unwrap();
    assert_ne!(first, second);
    assert_eq!(w.error((0, second)), None);
}

#[test]
fn giving_up_leaves_nothing_behind() {
    for delay in (0..200).step_by(5) {
        let mut w = World::without_relay(2, 10);
        let to = w.direct(1);
        w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
        w.run(MS * delay);
        w.nodes[0].cancel_connect(to.node, PROTOCOL, w.now);
        assert!(w.nodes[0].peers.values().all(|p| p.dial.is_none()));
        w.run(SECOND);
        assert!(w.nodes[0].connections.values().all(|e| e.conn.error().is_some()));
        while let Some(id) = w.nodes[1].accept(Waker::noop()) {
            w.release((1, id.unwrap()));
        }
        w.assert_clean();
    }
}

#[test]
fn a_relay_may_refuse() {
    let mut w = World::new(1, 11);
    w.relay.refuse = true;
    let refusal = w.wait(SECOND, |w| w.nodes[0].refusal());
    assert_eq!(refusal, Refusal::NotAllowed);
    assert!(w.nodes[0].online_relays().is_empty());
    let to: NodeAddr = new_key().node_id().into();
    // Fails at once, now that this is known.
    let started = w.now;
    let refused = Err(ConnectError::RelayRefused(refusal));
    assert_eq!(w.connect(0, to.clone()), refused);
    let other = w.add(options(new_key(), vec![]));
    assert_eq!(w.connect(other, to.with_relay(w.relay_addr())), refused);
    assert!(w.now < started + SECOND);
    w.relay.refuse = false;
    w.wait(31 * SECOND, |w| w.nodes[0].online_relays().pop());
    assert_eq!(w.nodes[0].refusal(), None);
}

#[test]
fn an_expired_credential_is_not_shown_again_and_again() {
    use control::feature::{CREDENTIALS, WAYS};
    let credential = |text: &str| vec![Access::Credential(text.into())];
    for knows in [true, false] {
        let mut w = World::new(0, 11);
        let features: &[u8] = if knows { &[WAYS, CREDENTIALS] } else { &[WAYS] };
        let start_relay = |w: &mut World| {
            w.relay = FakeRelay::with_features(w.relay.key.clone(), features);
            w.relay.credential = b"new".to_vec();
        };
        start_relay(&mut w);
        let relay = w.relay_addr();
        let n = w.add(options(new_key(), vec![(relay.clone(), credential("old"))]));
        let refusal = w.wait(SECOND, |w| w.nodes[n].refusal());
        if !knows {
            // An older relay would not answer at all.
            assert_eq!((refusal, w.nodes[n].expired()), (Refusal::NotAllowed, None));
            continue;
        }
        assert_eq!(refusal, Refusal::CredentialExpired);
        assert_eq!(w.nodes[n].expired(), Some(relay.clone()));
        // The relay does not keep nodes that are not registered.
        start_relay(&mut w);
        w.run(500 * SECOND);
        assert_eq!(w.nodes[n].refusal(), Some(Refusal::CredentialExpired));
        assert_eq!(w.relay.handshakes, 0);
        w.run(150 * SECOND);
        assert_eq!(w.relay.handshakes, 1);

        let now = w.now;
        w.nodes[n].set_access(&relay.node, credential("new"), now).unwrap();
        w.wait(SECOND, |w| w.nodes[n].online_relays().pop());
        assert_eq!((w.nodes[n].refusal(), w.nodes[n].expired()), (None, None));

        // A new one in time keeps everything.
        w.relay.credential = b"newer".to_vec();
        let handshakes = w.relay.handshakes;
        let now = w.now;
        w.nodes[n].set_access(&relay.node, credential("newer"), now).unwrap();
        w.run(SECOND);
        assert_eq!(w.nodes[n].online_relays(), [relay]);
        assert_eq!((w.nodes[n].expired(), w.relay.handshakes), (None, handshakes));
    }
}

#[test]
fn relays_of_others_are_left_when_no_longer_needed() {
    for udp in [true, false] {
        let mut w = World::new(1, 12);
        w.udp_to_relay = udp;
        let n = w.add(options(new_key(), vec![]));
        let to = w.by_relay(0).with_relay(w.relay_addr());
        for _ in 0..2 {
            let a = w.connect(n, to.clone()).unwrap();
            assert!(w.nodes[n].online_relays().is_empty(), "it is not this node's own relay");
            w.run(100 * SECOND);
            assert_eq!(w.error((n, a)), None);
            assert_eq!(w.nodes[n].relays.len(), 1);
            w.release((n, a));
            // Connecting again must work although it is being left.
            w.wait(65 * SECOND, |w| {
                w.nodes[n].relays.values().all(|h| h.relay.is_closed()).then_some(())
            });
        }
        w.run(95 * SECOND);
        assert_eq!(w.nodes[n].relays.len(), 0);
        assert_eq!(w.relay.clients.len(), 1);
        assert_eq!(w.nodes[0].relays.len(), 1);
    }
}

#[test]
fn busy_links_get_no_packets() {
    let mut w = World::without_relay(2, 13);
    let a = w.connect(0, w.direct(1)).unwrap();
    let b = w.accept(1);
    let mut pauses = 0;
    w.transfer((0, a), (1, b), 32 << 20, |w, received| {
        if received > (pauses + 1) << 20 && pauses < 3 {
            pauses += 1;
            w.busy = true;
            w.step();
            w.run(30 * MS);
            let before = w.delivered;
            w.run(5 * SECOND);
            assert_eq!(w.delivered, before);
            w.busy = false;
            w.nodes.iter_mut().for_each(Engine::on_link_free);
        }
    });
    assert_eq!(pauses, 3);
}

#[test]
fn unaccepted_connections_are_limited() {
    let mut w = World::without_relay(1, 14);
    for i in 0..5 {
        let n = w.add(Options { protocols: vec![], ..options(new_key(), vec![]) });
        // As if many others were waiting.
        w.nodes[0].incoming = (0..MAX_INCOMING as u64 - 2).collect();
        let waiting = w.nodes[0].incoming.len();
        assert_eq!(waiting, MAX_INCOMING - 2);
        w.nodes[0].incoming.extend((i >= 2).then_some([7, 8]).into_iter().flatten());
        let id = w.connect(n, w.direct(0)).unwrap();
        w.run(SECOND);
        let refused = (i >= 2).then_some(ConnectionError::ClosedByPeer(TOO_MANY));
        assert_eq!(w.error((n, id)), refused);
    }
}

#[test]
fn closing_tells_the_peers() {
    let mut w = World::new(3, 15);
    let a = w.connect(0, w.by_relay(1)).unwrap();
    let b = w.accept(1);
    w.connect(2, w.by_relay(0)).unwrap();
    let to = NodeAddr::new(new_key().node_id());
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    w.nodes[0].close(7, w.now);
    let result = w.nodes[0].poll_connect(to.node, PROTOCOL, Waker::noop());
    assert_eq!(result, Some(Err(ConnectError::Closed)));
    w.run(300 * MS);
    assert_eq!(w.error((0, a)), Some(ConnectionError::Closed));
    assert_eq!(w.error((1, b)), Some(ConnectionError::ClosedByPeer(7)));
    w.nodes[0].leave_relays(w.now);
    w.run(300 * MS);
    assert_eq!(w.relay.clients.len(), 2);
    // It no longer answers.
    assert_eq!(w.connect(1, w.by_relay(0)), Err(ConnectError::TimedOut));
    w.relay_up = false;
    w.run(60 * SECOND);
    assert_eq!(w.connect(1, w.by_relay(0)), Err(ConnectError::RelayUnreachable));
    // It is not to blame if there could have been another way.
    let both = NodeAddr { direct: w.direct(0).direct, ..w.by_relay(0) };
    assert_eq!(w.connect(1, both), Err(ConnectError::TimedOut));
}

/// Anyone can send anything to a node.
#[test]
fn garbage_does_no_harm() {
    let mut w = World::new(2, 16);
    let a = w.connect(0, w.by_relay(1)).unwrap();
    let b = w.accept(1);
    let mut captured = Vec::new();
    w.transfer((0, a), (1, b), 1 << 20, |w, _| {
        captured.extend(w.queue.values().take(2).cloned());
        for _ in 0..3.min(captured.len()) {
            let mut p = captured[w.rng.below(captured.len() as u64) as usize].clone();
            match w.rng.below(3) {
                0 => p.2.truncate(w.rng.below(p.2.len() as u64) as usize),
                1 => {
                    let at = w.rng.below(p.2.len() as u64) as usize;
                    p.2[at] ^= 1 << w.rng.below(8);
                }
                _ => p.1 = Remote::Udp(addr(w.rng.below(250) as usize)),
            }
            if p.0 != RELAY {
                w.nodes[p.0].receive(p.1, &p.2, w.now);
            }
        }
    });
    assert_eq!(w.nodes[0].connections.len() + w.nodes[1].connections.len(), 2);
}

#[test]
fn finished_streams_arrive_although_the_connection_was_dropped() {
    let waker = Waker::noop();
    for close in [false, true] {
        let mut w = World::without_relay(2, 17);
        let a = w.connect(0, w.direct(1)).unwrap();
        let b = w.accept(1);
        let data = vec![7; 1 << 20];
        let n = w.nodes[0].with(a, |c| {
            let s = c.open(waker).unwrap();
            let n = c.write(s, &data, waker).unwrap();
            c.finish(s).unwrap();
            // Not finished, so nobody can expect that it arrives.
            let s = c.open(waker).unwrap();
            c.write(s, &data, waker).unwrap();
            n
        });
        w.release((0, a));
        if close {
            w.nodes[0].close(5, w.now);
        }
        assert!(!w.nodes[0].is_settled());
        w.wait(5 * SECOND, |w| w.nodes[0].is_settled().then_some(()));
        w.run(100 * MS);
        assert_eq!(w.error((1, b)), Some(ConnectionError::ClosedByPeer(0)));
        let mut buf = vec![0; 2 << 20];
        let read = w.nodes[1].with(b, |c| {
            let s = c.accept(waker).unwrap();
            c.read(s, &mut buf, waker).unwrap()
        });
        assert_eq!(read, n);
        assert_eq!(n, Some(data.len()));
    }
}

#[test]
fn undeliverable_data_does_not_keep_a_connection_forever() {
    let waker = Waker::noop();
    let mut w = World::without_relay(2, 18);
    let a = w.connect(0, w.direct(1)).unwrap();
    // The peer never reads, so more than its window cannot be delivered.
    w.nodes[0].with(a, |c| {
        let s = c.open(waker).unwrap();
        while c.write(s, &[0; 4096], waker).is_ok() {}
        c.finish(s).unwrap();
    });
    w.release((0, a));
    w.run(FLUSH_TIMEOUT - SECOND);
    assert_eq!(w.error((0, a)), None);
    w.run(2 * SECOND);
    assert_eq!(w.error((0, a)), Some(ConnectionError::Closed));
}

/// The node with the smaller ID must give up its own attempt early.
#[test]
fn an_attempt_that_hangs_does_not_delay_the_one_of_the_peer() {
    for lost in 0..2 {
        let mut w = World::without_relay(2, 19);
        let ids = [w.id(0), w.id(1)];
        let nowhere = NodeAddr::new(ids[1 - lost]).with_direct(nowhere());
        w.nodes[lost].connect(nowhere, PROTOCOL, w.now).unwrap();
        w.run(50 * MS);
        let right = w.direct(lost);
        w.nodes[1 - lost].connect(right, PROTOCOL, w.now).unwrap();
        for n in 0..2 {
            let poll = |w: &mut World| w.nodes[n].poll_connect(ids[1 - n], PROTOCOL, Waker::noop());
            w.wait(3 * SECOND, poll).unwrap();
        }
    }
}

#[test]
fn addresses_are_tried_again() {
    let mut w = World::without_relay(2, 20);
    w.udp_direct = false;
    let to = w.direct(1);
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    w.run(attempt::TIMEOUT + 100 * MS);
    w.udp_direct = true;
    w.wait(3 * SECOND, |w| w.nodes[0].poll_connect(to.node, PROTOCOL, Waker::noop())).unwrap();
}

/// Only the relay itself can deliver packets of other nodes, and only for this one.
#[test]
fn relayed_packets_must_come_from_the_relay() {
    let mut w = World::new(2, 21);
    w.run(SECOND);
    let to = w.by_relay(1);
    w.nodes[0].connect(to, PROTOCOL, w.now).unwrap();
    let (from, packet) = w.wait(SECOND, |w| {
        let mut on_way = w.queue.values().filter(|(to, ..)| *to == 1);
        on_way.find(|p| Relayed::decode(&p.2).is_ok()).map(|p| (p.1, p.2.clone()))
    });
    w.queue.clear();
    let pending = |w: &World| w.nodes[1].listener.as_ref().unwrap().pending();
    w.nodes[1].receive(Remote::Udp(addr(77)), &packet, w.now);
    assert_eq!(pending(&w), 0);
    let mut other = Relayed::decode(&packet).unwrap();
    other.destination = RelayAddress(5);
    w.nodes[1].receive(from, &other.encode().unwrap(), w.now);
    assert_eq!(pending(&w), 0);
    w.nodes[1].receive(from, &packet, w.now);
    assert_eq!(pending(&w), 1);
}

#[test]
fn a_new_link_is_used_although_the_old_one_was_busy() {
    let mut w = World::new(2, 22);
    w.udp_to_relay = false;
    let a = w.connect(0, w.by_relay(1)).unwrap();
    let b = w.accept(1);
    w.transfer((0, a), (1, b), 4 << 20, |w, received| {
        if received > 1 << 20 && w.busy_link.is_none() {
            w.busy_link = w.nodes[0].relays.values().next().unwrap().relay.link();
            w.wait(SECOND, |w| (!w.nodes[0].blocked.is_empty()).then_some(()));
            w.restart_relay();
        }
    });
    assert!(w.busy_link.is_some());
}

#[test]
fn interrupted_connections_continue_at_once() {
    let mut w = World::new(2, 23);
    let a = w.connect(0, w.by_relay(1)).unwrap();
    let b = w.accept(1);
    let (mut outage, mut online, mut resumed) = (None, None, None);
    w.transfer((0, a), (1, b), 4 << 20, |w, received| {
        if received > 1 << 20 && outage.is_none() {
            w.restart_relay();
            w.relay_up = false;
            outage = Some((w.now, 0));
        }
        let Some((since, before)) = &mut outage else { return };
        if w.now < *since + 20 * SECOND {
            *before = received;
            return;
        }
        w.relay_up = true;
        if online.is_none() && w.nodes.iter().all(|n| !n.online_relays().is_empty()) {
            online = Some(w.now);
        }
        if resumed.is_none() && received > *before {
            resumed = Some(w.now);
        }
    });
    let took = resumed.unwrap().saturating_sub(online.unwrap());
    assert!(took < 150 * MS, "{took:?}");
}

#[test]
fn idle_nodes_stay_registered() {
    let mut w = World::new(1, 24);
    w.run(200 * SECOND);
    assert_eq!((w.relay.handshakes, w.resolved), (1, 1));
    // A restart is noticed with the next ping.
    w.restart_relay();
    w.wait(16 * SECOND, |w| (w.relay.clients.len() == 1).then_some(()));
}

#[test]
fn unreachable_relays_are_not_tried_all_the_time() {
    let mut w = World::new(1, 25);
    w.resolvable = false;
    w.run(100 * SECOND);
    assert!((8..13).contains(&w.resolved), "{}", w.resolved);
    // Two programs with the same key must not take turns all the time.
    let mut w = World::new(0, 26);
    let key = new_key();
    for _ in 0..2 {
        let relay = (w.relay_addr(), vec![Access::Listed]);
        w.add(options(key.clone(), vec![relay]));
    }
    w.run(100 * SECOND);
    assert!((3..12).contains(&w.relay.handshakes), "{}", w.relay.handshakes);
}

#[test]
fn only_one_link_to_a_relay_stays() {
    let mut raced = 0;
    for delay in (900..1200).step_by(10) {
        let mut w = World::new(1, 27);
        w.udp_to_relay = false;
        w.tcp_delay = 400 * MS;
        w.run(MS * delay);
        w.udp_to_relay = true;
        w.run(20 * SECOND);
        let link = w.nodes[0].relays.values().next().unwrap().relay.link().unwrap();
        let udp = matches!(link, Remote::Udp(_));
        raced += usize::from(udp && w.connections > 0);
        assert_eq!(w.tcp.len(), usize::from(!udp), "after {delay} ms");
    }
    assert!(raced > 0, "UDP was never the faster one");
}

#[test]
fn unknown_sessions_are_answered_but_not_too_often() {
    let mut w = World::without_relay(2, 28);
    let a = w.connect(0, w.direct(1)).unwrap();
    let mut packet = w.wait(21 * SECOND, |w| {
        w.nodes[0].with(a, |c| c.send_datagram(&[0; 500])).unwrap().unwrap();
        w.nodes[0].poll(w.now, |_| true).map(|p| p.1).filter(|p| destination(p).is_some())
    });
    // The peer has another session ID now.
    let id = destination(&packet).unwrap().to_be_bytes();
    let at = packet.windows(8).position(|w| w == id).unwrap();
    packet[at] ^= 1;
    w.nodes[1].outgoing.clear();
    for i in 1..500 {
        w.nodes[1].receive(Remote::Udp(addr(0)), &packet, w.now);
        assert_eq!(w.nodes[1].outgoing.len(), i.min(MAX_RESETS as usize));
    }
    w.nodes[1].receive(Remote::Udp(addr(0)), &packet, w.now + SECOND);
    assert_eq!(w.nodes[1].outgoing.len(), MAX_RESETS as usize + 1);
}

/// Connects two nodes and returns the connection at both.
fn connected(w: &mut World, a: usize, b: usize) -> [(usize, ConnectionId); 2] {
    let first = w.connect(a, w.by_relay(b)).unwrap();
    let second = w.accept(b);
    [(a, first), (b, second)]
}

fn route(w: &World, (node, id): (usize, ConnectionId)) -> Route {
    w.nodes[node].route(id).unwrap()
}

fn is_direct(w: &World, end: (usize, ConnectionId)) -> bool {
    matches!(route(w, end), Route::Direct(_))
}

#[test]
fn nodes_behind_nats_reach_each_other() {
    use NatKind::*;
    for (a, b, possible) in [
        (Open, Open, true),
        (Address, Address, true),
        (Port, Port, true),
        (Port, Address, true),
        (Symmetric, Open, true),
        (Symmetric, Address, true),
        (Symmetric, Port, false),
        (Symmetric, Symmetric, false),
    ] {
        for seed in 0..6 {
            for swap in [false, true] {
                let mut w = World::new(0, seed);
                w.udp_direct = true;
                let (a, b) = if swap { (b, a) } else { (a, b) };
                let (x, y) = (w.add_nat(a, 1)[0], w.add_nat(b, 1)[0]);
                let ends = connected(&mut w, x, y);
                w.loss = seed % 3 * 5;
                w.run(4 * SECOND);
                for end in ends {
                    assert_eq!(is_direct(&w, end), possible, "{a:?} {b:?} {seed}");
                }
                w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
                w.transfer(ends[1], ends[0], 1 << 20, |_, _| {});
                // It stays like this, and nothing is sent all the time.
                w.loss = 0;
                w.run(70 * SECOND);
                let before = w.delivered;
                w.run(60 * SECOND);
                assert!(w.delivered < before + 150, "{} packets", w.delivered - before);
                assert_eq!(is_direct(&w, ends[0]), possible);
                ends.into_iter().for_each(|e| w.release(e));
                w.loss = 0;
                w.assert_clean();
            }
        }
    }
}

/// If a firewall lets only TCP through, both sides have to connect at the same time.
#[test]
fn tcp_gets_through_nats() {
    use NatKind::*;
    for (a, b, possible) in [
        (Open, Open, true),
        (Address, Port, true),
        (Port, Port, true),
        (Symmetric, Open, false),
        (Symmetric, Port, false),
        (Symmetric, Symmetric, false),
    ] {
        for seed in 0..6 {
            let mut w = World::new(0, seed);
            (w.udp_to_relay, w.tcp_punch) = (seed % 2 == 0, true);
            let (a, b) = if seed % 3 == 0 { (b, a) } else { (a, b) };
            let (x, y) = (w.add_nat(a, 1)[0], w.add_nat(b, 1)[0]);
            let ends = connected(&mut w, x, y);
            w.run(8 * SECOND);
            let is_tcp = |w: &World, end| matches!(route(w, end), Route::DirectTcp(_));
            for end in ends {
                assert_eq!(is_tcp(&w, end), possible, "{a:?} {b:?} {seed}");
            }
            w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
            w.transfer(ends[1], ends[0], 1 << 20, |_, _| {});
            if possible {
                // One attempt was enough, and a lost connection is made again.
                assert!(w.ports <= 2, "{}", w.ports);
                let link = *w.punched.keys().next().unwrap();
                assert_eq!(w.punched.len(), 1);
                w.end_tcp(link, None);
                w.run(8 * SECOND);
                assert!(ends.into_iter().all(|e| is_tcp(&w, e)));
                assert_eq!(w.punched.len(), 1);
            }
            let before = w.ports;
            w.run(600 * SECOND);
            let more = w.ports - before;
            assert!(if possible { more == 0 } else { (2..=10).contains(&more) }, "{more}");
            ends.into_iter().for_each(|e| w.release(e));
            w.assert_clean();
        }
    }
}

#[test]
fn ports_for_tcp_are_only_told_to_those_who_need_them() {
    let mut w = World::new(0, 5);
    w.tcp_punch = true;
    let nodes: Vec<_> = (0..3).map(|_| w.add_nat(NatKind::Port, 1)[0]).collect();
    let first = connected(&mut w, nodes[0], nodes[1]);
    let second = connected(&mut w, nodes[0], nodes[2]);
    w.run(10 * SECOND);
    let is_tcp = |w: &World, end| matches!(route(w, end), Route::DirectTcp(_));
    assert!(first.into_iter().chain(second).all(|e| is_tcp(&w, e)));
    // One port is enough for connecting to several nodes.
    assert!(w.ports <= 4, "{}", w.ports);
    // A direct path over UDP is better, and then nobody wants another one.
    w.udp_direct = true;
    w.nodes[nodes[0]].set_local(vec![], w.now);
    let before = w.ports;
    w.run(120 * SECOND);
    assert_eq!(w.ports, before);
}

/// Some providers spread the packets of a node over several public addresses.
#[test]
fn nats_with_several_public_addresses_are_passed() {
    // If both sides have such a NAT, there may be no pair of addresses that both use.
    for (a, b, expected) in [(1, 2, 60), (3, 1, 56), (2, 2, 48), (3, 2, 45)] {
        let mut direct = 0;
        for seed in 0..60 {
            let mut w = World::new(0, seed);
            w.udp_direct = true;
            let nodes = [a, b].map(|ips| {
                let n = w.add_nat(NatKind::Port, 1)[0];
                let nat = w.nats.last_mut().unwrap();
                nat.ips = ips;
                // Other ports, so that the choice of the address differs.
                let others = (0..seed as u16).map(|i| ((usize::MAX - i as usize, None), 1000 + i));
                nat.ports.extend(others);
                n
            });
            w.run(3 * SECOND);
            let ends = connected(&mut w, nodes[0], nodes[1]);
            w.run(2 * SECOND);
            direct += usize::from(ends.iter().all(|e| is_direct(&w, *e)));
            w.transfer(ends[0], ends[1], 50_000, |_, _| {});
        }
        assert!(direct >= expected, "{a} and {b}: {direct} of 60");
    }
}

/// The public addresses that a node knows of, with those that the relay saw first.
fn public(w: &World, node: usize) -> Vec<SocketAddr> {
    w.nodes[node].observed().map(|c| c.addr).collect()
}

#[test]
fn looking_for_public_addresses_ends_soon() {
    for (ips, loss) in [(1, 0), (2, 0), (2, 30)] {
        let mut complete = 0;
        for seed in 0..10 {
            let mut w = World::new(0, seed);
            let n = w.add_nat(NatKind::Port, 1)[0];
            w.nats[0].ips = ips;
            w.loss = loss;
            // With many losses, the session may use TCP at first.
            w.wait(120 * SECOND, |w| (w.scouts == 8).then_some(()));
            w.run(SECOND);
            w.loss = 0;
            let found = public(&w, n);
            complete += usize::from(found.len() == usize::from(ips));
            assert!(found.iter().all(|a| a.port() == found[0].port()));
            // Others learn all of them.
            assert!(found.iter().all(|a| w.nodes[n].addr().direct.contains(a)));
            // After losses, there may be another session.
            if loss == 0 {
                w.run(600 * SECOND);
                assert_eq!((w.scouts, public(&w, n)), (8, found));
            }
        }
        assert!(complete >= if loss == 0 { 10 } else { 6 }, "{ips} {loss}: {complete}");
    }
}

#[test]
fn only_some_public_addresses_are_announced() {
    let mut w = World::new(0, 1);
    let n = w.add_nat(NatKind::Port, 1)[0];
    w.nats[0].ips = 200;
    w.wait(5 * SECOND, |w| (w.scouts == 4).then_some(()));
    // The second round is not forgotten if nothing else happens.
    assert!(w.nodes[n].next_wakeup() <= w.now + SECOND);
    w.run(3 * SECOND);
    let found = public(&w, n);
    assert_eq!((w.scouts, found.len()), (8, 4));
    let seen = w.relay.clients.keys().next().unwrap().addr();
    assert_eq!(seen, Some(found[0]), "the one that is certain comes first");
}

#[test]
fn public_addresses_of_another_network_are_found_again() {
    let mut w = World::new(0, 1);
    let n = w.add_nat(NatKind::Port, 1)[0];
    w.nats[0].ips = 2;
    w.run(20 * SECOND);
    let old = public(&w, n);
    // Changes that follow each other quickly are not all looked at.
    for nat in 1..4 {
        w.nats.push(Nat::new(NatKind::Port));
        w.nats[nat].ips = 2;
        w.behind.insert(n, nat);
        w.run(20 * SECOND);
    }
    w.run(60 * SECOND);
    let new = public(&w, n);
    assert!(new.len() == 2 && new.iter().all(|a| !old.contains(a)), "{old:?} {new:?}");
    assert!(new.iter().all(|a| Nat::find(a.ip()) == Some(3)), "{new:?}");
    assert!(w.scouts <= 24, "{}", w.scouts);
}

#[test]
fn public_addresses_are_not_looked_for_without_direct_paths() {
    let mut w = World::new(0, 1);
    let relay = (w.relay_addr(), vec![Access::Listed]);
    let n = w.add(Options { relay_only: true, ..options(new_key(), vec![relay]) });
    w.run(10 * SECOND);
    assert!(w.nodes[n].online_relays().len() == 1 && w.scouts == 0);
}

#[test]
fn nodes_in_the_same_network_use_it() {
    for kind in [NatKind::Open, NatKind::Symmetric] {
        let mut w = World::new(0, 1);
        w.udp_direct = true;
        let nodes = w.add_nat(kind, 3);
        let ends = connected(&mut w, nodes[0], nodes[2]);
        w.run(SECOND);
        for (i, end) in ends.into_iter().enumerate() {
            assert_eq!(route(&w, end), Route::Direct(w.private(ends[1 - i].0)));
        }
        // Also if there is no relay.
        w.udp_to_relay = false;
        w.relay_up = false;
        let to = NodeAddr::new(w.id(nodes[1])).with_direct(w.private(nodes[1]));
        let started = w.now;
        w.connect(nodes[0], to).unwrap();
        assert!(w.now < started + 200 * MS);
    }
}

/// Another network may use the same private addresses.
#[test]
fn a_node_with_the_same_address_is_not_confused_with_the_peer() {
    let mut w = World::new(0, 2);
    w.udp_direct = true;
    let here = w.add_nat(NatKind::Port, 2);
    let there = w.add_nat(NatKind::Port, 2);
    assert_eq!(w.private(here[1]), w.private(there[1]));
    let to = w.by_relay(there[1]).with_relay(w.relay_addr()).with_direct(w.private(there[1]));
    w.run(SECOND);
    let started = w.now;
    let a = w.connect(here[0], to).unwrap();
    assert!(w.now < started + 1500 * MS, "took {:?}", w.now - started);
    let b = w.accept(there[1]);
    assert_eq!(w.nodes[here[0]].peer(a).unwrap().0, w.id(there[1]));
    w.run(SECOND);
    let ends = [(here[0], a), (there[1], b)];
    assert!(ends.iter().all(|e| is_direct(&w, *e)));
    w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
}

#[test]
fn broken_direct_paths_are_replaced_by_the_relay() {
    for seed in 0..6 {
        for sender in 0..2 {
            let mut w = World::new(0, seed);
            w.udp_direct = true;
            let (x, y) = (w.add_nat(NatKind::Port, 1)[0], w.add_nat(NatKind::Port, 1)[0]);
            let ends = connected(&mut w, x, y);
            w.run(SECOND);
            assert!(ends.iter().all(|e| is_direct(&w, *e)));
            let (mut changes, mut last) = (0, (0, w.now));
            w.transfer(ends[sender], ends[1 - sender], 12 << 20, |w, received| {
                if received > last.0 {
                    last = (received, w.now);
                }
                assert!(w.now < last.1 + 700 * MS, "seed {seed} waits after {changes} changes");
                if received >> 20 > changes {
                    changes = received >> 20;
                    w.udp_direct = changes % 4 != 1;
                }
            });
            assert!(changes > 8);
            // It is used again when it works.
            w.udp_direct = true;
            w.run(20 * SECOND);
            assert!(ends.iter().all(|e| is_direct(&w, *e)), "seed {seed}");
        }
    }
}

/// Paths can also break while nothing is sent.
#[test]
fn idle_connections_notice_broken_paths() {
    let mut w = World::new(0, 3);
    w.udp_direct = true;
    let (x, y) = (w.add_nat(NatKind::Port, 1)[0], w.add_nat(NatKind::Port, 1)[0]);
    let ends = connected(&mut w, x, y);
    w.run(100 * SECOND);
    assert!(ends.iter().all(|e| is_direct(&w, *e)), "NATs are kept open");
    w.udp_direct = false;
    w.run(25 * SECOND);
    assert!(ends.iter().all(|e| !is_direct(&w, *e)));
    w.transfer(ends[0], ends[1], 1000, |_, _| {});
}

/// As if a NAT had restarted, or a node had moved to another network.
#[test]
fn addresses_may_change() {
    for with_relay in [true, false] {
        let mut w = World::new(0, 4);
        w.udp_direct = true;
        let x = w.add_nat(NatKind::Port, 1)[0];
        let y = w.add(options(new_key(), vec![]));
        let to = match with_relay {
            true => w.direct(y).with_relay(w.relay_addr()),
            false => w.direct(y),
        };
        let a = w.connect(x, to).unwrap();
        let ends = [(x, a), (y, w.accept(y))];
        let mut changed = false;
        w.transfer(ends[1], ends[0], 8 << 20, |w, received| {
            if received > 2 << 20 && !changed {
                changed = true;
                w.nats[0].ports.clear();
                w.nats[0].sent.clear();
                for i in 0..50 {
                    // Others use the old ports now.
                    w.nats[0].ports.insert((usize::MAX - i, None), 1000 + i as u16);
                }
            }
        });
        w.run(SECOND);
        assert!(ends.iter().all(|e| is_direct(&w, *e)));
    }
}

#[test]
fn connections_that_started_directly_can_fall_back() {
    let mut w = World::new(1, 5);
    w.udp_direct = true;
    let n = w.add(options(new_key(), vec![]));
    let a = w.connect(n, w.direct(0).with_relay(w.relay_addr())).unwrap();
    let ends = [(n, a), (0, w.accept(0))];
    assert!(is_direct(&w, ends[0]));
    // The relay is not left while it may be needed.
    w.run(100 * SECOND);
    assert_eq!(w.relay.clients.len(), 2);
    w.udp_direct = false;
    let started = w.now;
    w.transfer(ends[0], ends[1], 1000, |_, _| {});
    assert!(w.now < started + SECOND);
    w.run(SECOND);
    assert!(!is_direct(&w, ends[0]));
}

fn listen_tcp(w: &mut World, node: usize) {
    let local = Candidate { transport: Transport::Tcp, addr: tcp_addr(node) };
    w.nodes[node].set_local(vec![local], w.now);
}

#[test]
fn tcp_is_used_if_udp_is_blocked() {
    for relay in [true, false] {
        let mut w = World::new(2, 6);
        w.udp_to_relay = false;
        listen_tcp(&mut w, 1);
        let ends = match relay {
            true => connected(&mut w, 0, 1),
            false => {
                w.relay_up = false;
                let a = w.connect(0, NodeAddr::new(w.id(1)).with_tcp(tcp_addr(1))).unwrap();
                assert!(w.now < START + SECOND);
                [(0, a), (1, w.accept(1))]
            }
        };
        w.run(5 * SECOND);
        assert_eq!(route(&w, ends[0]), Route::DirectTcp(tcp_addr(1)));
        assert_eq!(route(&w, ends[1]), Route::DirectTcp(addr(0)));
        w.transfer(ends[1], ends[0], 1 << 20, |_, _| {});
        let direct = |w: &World| w.tcp.values().filter(|(_, b)| *b != RELAY).count();
        assert_eq!(direct(&w), 1);
        if relay {
            // The connection breaks, and cannot be made again for some time.
            w.tcp_direct = false;
            let mut broken = false;
            w.transfer(ends[0], ends[1], 4 << 20, |w, received| {
                if received > 1 << 20 && !broken {
                    broken = true;
                    let link = w.tcp.iter().find(|(_, (_, b))| *b != RELAY);
                    let link = *link.unwrap().0;
                    w.end_tcp(link, None);
                }
            });
            assert_eq!(route(&w, ends[0]), Route::Relay(w.relay.key.node_id()));
            w.tcp_direct = true;
            w.run(65 * SECOND);
            assert_eq!(route(&w, ends[0]), Route::DirectTcp(tcp_addr(1)));
        }
        if !relay {
            // There is no other way, so the connection is made again.
            for _ in 0..3 {
                let link = *w.tcp.iter().next().unwrap().0;
                w.end_tcp(link, None);
                w.run(500 * MS);
                let started = w.now;
                w.transfer(ends[0], ends[1], 1000, |_, _| {});
                w.transfer(ends[1], ends[0], 1000, |_, _| {});
                assert!(w.now < started + SECOND);
                w.run(60 * SECOND);
            }
        }
        ends.into_iter().for_each(|e| w.release(e));
        w.run(60 * SECOND);
        assert_eq!(direct(&w), 0, "unused TCP connections are closed");
        assert!(w.nodes.iter().all(|n| n.links.is_empty()));
    }
}

#[test]
fn strangers_cannot_hold_many_tcp_connections() {
    let mut w = World::without_relay(1, 7);
    let mut accepted = 0;
    for i in 0..2000_u32 {
        let source = [20, (i >> 11) as u8, (i >> 3) as u8, 1];
        let remote = Remote::Stream { addr: (source, 1).into(), connection: u64::from(i) };
        accepted += usize::from(w.nodes[0].on_tcp_accepted(remote, w.now));
    }
    assert_eq!(accepted, MAX_LINKS);
    let e = &mut w.nodes[0];
    while e.poll(w.now + 45 * SECOND, |_| true).is_some() {}
    assert_eq!(e.take_unused().len(), MAX_LINKS);
    let one_source = |i| Remote::Stream { addr: ([9, 9, 9, 9], i).into(), connection: i.into() };
    let accepted = (0..100).filter(|i| e.on_tcp_accepted(one_source(*i), w.now)).count();
    assert_eq!(accepted, MAX_LINKS_PER_SOURCE);
}

/// Neither the sender nor the receiver of data may depend on the broken direction.
#[test]
fn paths_that_break_in_one_direction_are_replaced() {
    for sender in 0..2 {
        for broken in [(0, 1), (1, 0)] {
            let mut w = World::new(2, 8);
            w.udp_direct = true;
            let ends = connected(&mut w, 0, 1);
            w.run(SECOND);
            assert!(ends.iter().all(|e| is_direct(&w, *e)));
            let mut last = (0, w.now);
            w.transfer(ends[sender], ends[1 - sender], 6 << 20, |w, received| {
                if received > last.0 {
                    last = (received, w.now);
                }
                assert!(w.now < last.1 + 700 * MS, "{sender} {broken:?}");
                if received > 1 << 20 {
                    w.broken.insert(broken);
                }
            });
            // Then the other direction needs the relay, too, as soon as it is used.
            w.transfer(ends[1 - sender], ends[sender], 1 << 20, |_, _| {});
            w.run(25 * SECOND);
            assert!(!is_direct(&w, ends[broken.0]));
            w.broken.clear();
            w.run(65 * SECOND);
            assert!(ends.iter().all(|e| is_direct(&w, *e)));
        }
    }
}

#[test]
fn paths_for_small_packets_only_are_not_used() {
    let mut w = World::new(2, 9);
    w.udp_direct = true;
    w.max_direct = 1100;
    let ends = connected(&mut w, 0, 1);
    w.transfer(ends[0], ends[1], 1 << 20, |w, _| assert!(!is_direct(w, ends[0])));
    w.run(30 * SECOND);
    assert!(ends.iter().all(|e| !is_direct(&w, *e)));
}

#[test]
fn addresses_stay_private_if_only_relays_may_be_used() {
    for relay_only in 0..2 {
        let mut w = World::new(1, 10);
        (w.udp_direct, w.tcp_punch) = (true, true);
        let relay = (w.relay_addr(), vec![Access::Listed]);
        let n = w.add(Options { relay_only: true, ..options(new_key(), vec![relay]) });
        let local = Candidate { transport: Transport::Udp, addr: addr(n) };
        w.nodes[n].set_local(vec![local], w.now);
        listen_tcp(&mut w, 0);
        let ends = connected(&mut w, [0, n][relay_only], [n, 0][relay_only]);
        w.transfer(ends[0], ends[1], 1 << 20, |_, _| {});
        w.run(20 * SECOND);
        assert!(ends.iter().all(|e| !is_direct(&w, *e)));
        assert!(!w.revealed.contains(&n) && w.tcp.is_empty());
        assert!(w.punching.iter().all(|p| p.1 != n) && w.punched.is_empty());
        let addr = w.nodes[n].addr();
        assert!(addr.direct.is_empty() && addr.relays.len() == 1);
        // Not even somebody who knows the address gets an answer.
        assert!(w.connect(0, w.direct(n)).is_ok(), "the connection exists");
        let stranger = w.add(options(new_key(), vec![]));
        assert_eq!(w.connect(stranger, w.direct(n)), Err(ConnectError::TimedOut));
        assert_eq!(w.connect(n, w.direct(stranger)), Err(ConnectError::TimedOut));
        assert!(!w.revealed.contains(&n));
    }
}

/// Whatever happens to the network, data arrives as long as there is some way.
#[test]
fn connections_survive_any_change_of_the_network() {
    // The last one is rare: acknowledgements only fit on a path that had failed before.
    for seed in (0..60).chain([1173]) {
        let mut w = World::new(0, seed);
        w.udp_direct = true;
        if seed % 4 == 0 {
            w.max_to_relay = 1000;
        }
        let kinds = [NatKind::Open, NatKind::Address, NatKind::Port, NatKind::Symmetric];
        let nodes: [usize; 2] = std::array::from_fn(|_| match w.rng.below(5) as usize {
            4 => {
                let relay = (w.relay_addr(), vec![Access::Listed]);
                let n = w.add(options(new_key(), vec![relay]));
                listen_tcp(&mut w, n);
                n
            }
            k => w.add_nat(kinds[k], 1)[0],
        });
        let ends = connected(&mut w, nodes[0], nodes[1]);
        let mut events = Vec::new();
        let mut next = w.now;
        for _ in 0..3 {
            for sender in 0..2 {
                w.transfer(ends[sender], ends[1 - sender], 3 << 20, |w, _| {
                    if w.now < next {
                        return;
                    }
                    next = w.now + MS * (20 + w.rng.below(4000) as u32);
                    let event = w.rng.below(if seed % 2 == 0 { 12 } else { 10 });
                    events.push((w.now, event));
                    match event {
                        0 | 1 => w.udp_direct = !w.udp_direct,
                        2 => w.relay_up = !w.relay_up,
                        3 => w.restart_relay(),
                        4 => w.udp_to_relay = !w.udp_to_relay,
                        5 => w.tcp_direct = !w.tcp_direct,
                        6 => w.loss = w.rng.below(4) * 3,
                        7 => drop(w.broken.insert((nodes[sender], nodes[1 - sender]))),
                        8 => w.broken.clear(),
                        10 => w.tcp_to_relay = !w.tcp_to_relay,
                        11 => w.max_to_relay = usize::MAX,
                        _ => {
                            for nat in &mut w.nats {
                                // Continues with other ports.
                                let used = nat.ports.len();
                                nat.sent.clear();
                                let old = std::mem::take(&mut nat.ports).into_values();
                                nat.ports =
                                    old.map(|p| ((usize::MAX - p as usize, None), p)).collect();
                                assert_eq!(nat.ports.len(), used);
                            }
                        }
                    }
                    if !w.relay_up && w.rng.below(2) == 0 {
                        w.relay_up = true;
                    }
                });
            }
        }
        for end in ends {
            assert_eq!(w.error(end), None, "seed {seed}: {events:?}");
            w.release(end);
        }
        (w.loss, w.relay_up, w.udp_to_relay) = (0, true, true);
        w.max_to_relay = usize::MAX;
        w.run(40 * SECOND);
        w.assert_clean();
    }
}

/// The peer must not end up with another session than this node.
#[test]
fn ways_that_are_equally_fast_do_not_get_mixed_up() {
    for seed in 0..100 {
        let mut w = World::new(2, seed);
        w.udp_direct = true;
        w.relay_delay = 4 * MS;
        w.run(SECOND);
        w.loss = seed % 3 * 5;
        let to = w.direct(1).with_relay(w.relay_addr());
        let a = w.connect(0, to).unwrap();
        let started = w.now;
        let ends = [(0, a), (1, w.accept(1))];
        assert!(w.loss > 0 || w.now < started + 100 * MS);
        w.transfer(ends[0], ends[1], 10_000, |_, _| {});
        w.run(15 * SECOND);
        for (n, id) in ends {
            assert_eq!(w.error((n, id)), None, "seed {seed}");
            assert_eq!(w.nodes[n].connections.len(), 1, "seed {seed}");
            w.release((n, id));
        }
        w.loss = 0;
        w.assert_clean();
    }
}

#[test]
fn tcp_is_not_used_without_a_reason() {
    let mut w = World::new(2, 11);
    w.udp_direct = true;
    listen_tcp(&mut w, 1);
    let direct = w.direct(1).with_tcp(tcp_addr(1)).with_relay(w.relay_addr());
    for to in [direct, w.by_relay(1)] {
        let a = w.connect(0, to).unwrap();
        w.run(30 * SECOND);
        assert!(is_direct(&w, (0, a)));
        assert_eq!(w.connections, 0);
        w.release((0, a));
        w.run(5 * SECOND);
    }
}

#[test]
fn new_addresses_are_announced() {
    let mut w = World::new(2, 12);
    let ends = connected(&mut w, 0, 1);
    w.run(20 * SECOND);
    assert_eq!(route(&w, ends[0]), Route::Relay(w.relay.key.node_id()));
    listen_tcp(&mut w, 1);
    w.run(4 * SECOND);
    assert_eq!(route(&w, ends[0]), Route::DirectTcp(tcp_addr(1)));
}

#[test]
fn a_lost_tcp_connection_is_made_again_while_connecting() {
    let mut w = World::without_relay(2, 13);
    let to = NodeAddr::new(w.id(1)).with_tcp(tcp_addr(1));
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    let link = w.wait(SECOND, |w| w.tcp.keys().next().copied());
    w.run(5 * MS);
    w.end_tcp(link, None);
    w.wait(2 * SECOND, |w| w.nodes[0].poll_connect(to.node, PROTOCOL, Waker::noop())).unwrap();
}

/// A computer that moved to another network should not wait for the next regular ping.
#[test]
fn relays_are_checked_when_the_network_changes() {
    let mut w = World::new(1, 14);
    w.run(2 * SECOND);
    w.udp_to_relay = false;
    let local = Candidate { transport: Transport::Udp, addr: ([10, 9, 9, 9], 1).into() };
    w.nodes[0].set_local(vec![local], w.now);
    w.wait(7 * SECOND, |w| (!w.tcp.is_empty()).then_some(()));
}

mod interfaces;
mod relays;
mod ways;
