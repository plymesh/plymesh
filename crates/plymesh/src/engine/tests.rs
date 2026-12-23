//! Several nodes and a relay on a simulated network.

use std::collections::BTreeMap;

use plymesh_proto::RelayAddress;
use plymesh_proto::control::{Candidate, FromRelay, RELAY_PROTOCOL, ToRelay, Transport};
use plymesh_proto::handshake::Standing;
use plymesh_proto::session::{Event, PathId, Session};

use super::*;
use crate::transport::{ConnectionError, ReadError, WriteError};

const MS: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);
const START: Time = Duration::from_secs(1000);
const PROTOCOL: &[u8] = b"test/1";
/// Number of the relay where nodes have indices.
const RELAY: usize = 200;

fn new_key() -> Arc<SecretKey> {
    Arc::new(SecretKey::generate().unwrap())
}

fn addr(node: usize) -> SocketAddr {
    ([10, 0, 0, node as u8], 1).into()
}

fn index(addr: SocketAddr) -> usize {
    match addr {
        SocketAddr::V4(a) => a.ip().octets()[3].into(),
        SocketAddr::V6(_) => unreachable!(),
    }
}

/// Does as little as possible. The real one is tested together with nodes elsewhere.
struct FakeRelay {
    key: Arc<SecretKey>,
    listener: Listener,
    clients: HashMap<Remote, (Session, PathId, NodeId, bool)>,
    outgoing: VecDeque<(Remote, Vec<u8>)>,
    refuse: bool,
}

fn relay_address(node: &NodeId) -> RelayAddress {
    RelayAddress(u64::from_be_bytes(node.as_bytes()[..8].try_into().unwrap()))
}

impl FakeRelay {
    fn new(key: Arc<SecretKey>) -> Self {
        let config = handshake::Config::new(key.clone(), Purpose::Relay, RELAY_PROTOCOL);
        let accept = Arc::new(|_, _: &NodeId, _: &[u8]| Decision::Accept(Standing::Idle));
        let listener = Listener::new(config.unwrap(), Limits::default(), accept).unwrap();
        Self { key, listener, clients: HashMap::new(), outgoing: VecDeque::new(), refuse: false }
    }

    fn registered(&self, address: RelayAddress) -> Option<Remote> {
        let mut all = self.clients.iter();
        all.find(|(_, c)| c.3 && relay_address(&c.2) == address).map(|(r, _)| *r)
    }

    fn receive(&mut self, from: Remote, packet: &[u8], now: Time) {
        if let Ok(r) = Relayed::decode(packet) {
            let sender = self.clients.get(&from);
            if sender.is_some_and(|c| c.3 && relay_address(&c.2) == r.source)
                && let Some(to) = self.registered(r.destination)
            {
                self.outgoing.push_back((to, packet.to_vec()));
            }
            return;
        }
        if let Some(id) = destination(packet) {
            let Some(c) = self.clients.get_mut(&from).filter(|c| c.0.local_id() == id) else {
                self.outgoing.extend(reset(&self.key, packet).map(|p| (from, p)));
                return;
            };
            let Ok(received) = c.0.open(packet, now) else { return };
            match received.event {
                Event::Data(data) => {
                    let msg = ToRelay::decode(&data).unwrap().unwrap();
                    self.on_message(from, msg, now);
                }
                Event::Closed(_) => drop(self.clients.remove(&from)),
                _ => {}
            }
            return;
        }
        if let Some(a) = self.listener.receive(from, packet, now) {
            let (mut session, peer) = (a.established.session, a.established.peer);
            self.clients.retain(|_, c| c.2 != peer);
            let path = session.open_path().unwrap();
            self.clients.insert(from, (session, path, peer, false));
        }
    }

    fn on_message(&mut self, from: Remote, msg: ToRelay, now: Time) {
        let observed = Candidate { transport: Transport::Udp, addr: from.addr().unwrap() };
        let answer = match msg {
            ToRelay::Register { request, .. } if self.refuse => {
                FromRelay::Refused { request, reason: Refusal::NotAllowed }
            }
            ToRelay::Register { request, .. } => {
                let c = self.clients.get_mut(&from).unwrap();
                c.3 = true;
                let address = relay_address(&c.2);
                FromRelay::Registered { request, address, observed, revocations: 0 }
            }
            ToRelay::Lookup { request, node, .. } => {
                let address = relay_address(&node);
                let address = self.registered(address).map(|_| address);
                FromRelay::Found { request, address }
            }
            ToRelay::Ping { nonce } => FromRelay::Pong { nonce, observed },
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
    queue: BTreeMap<(Time, u64), (usize, Remote, Vec<u8>)>,
    sequence: u64,
    /// Percent of datagrams.
    loss: u64,
    udp_to_relay: bool,
    udp_direct: bool,
    /// Which node has each TCP connection to the relay.
    tcp: BTreeMap<u64, usize>,
    connections: u64,
    busy: bool,
    delivered: usize,
}

fn options(key: Arc<SecretKey>, relays: Vec<(RelayAddr, Vec<Access>)>) -> Options {
    Options {
        key,
        protocols: vec![PROTOCOL.to_vec()],
        filter: Arc::new(|_, _| true),
        relays,
        settings: Settings::default(),
    }
}

impl World {
    /// Nodes that use the relay.
    fn new(nodes: usize, seed: u64) -> Self {
        let mut w = Self::without_relay(0, seed);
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
            queue: BTreeMap::new(),
            sequence: 0,
            loss: 0,
            udp_to_relay: true,
            udp_direct: true,
            tcp: BTreeMap::new(),
            connections: 0,
            busy: false,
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

    fn restart_relay(&mut self) {
        self.relay = FakeRelay::new(self.relay.key.clone());
        for (connection, node) in std::mem::take(&mut self.tcp) {
            let remote = Remote::Stream { addr: addr(RELAY), connection };
            self.nodes[node].on_disconnected(&remote, self.now);
        }
    }

    fn send(&mut self, from: usize, to: Remote, packet: Vec<u8>) {
        let (receiver, source) = match to {
            Remote::Udp(a) => {
                let to = index(a);
                let relayed = from == RELAY || to == RELAY;
                let open = if relayed { self.udp_to_relay } else { self.udp_direct };
                if !open || self.rng.below(100) < self.loss {
                    return;
                }
                (to, Remote::Udp(addr(from)))
            }
            Remote::Stream { connection, .. } => {
                let Some(node) = self.tcp.get(&connection) else { return };
                let to = if from == RELAY { *node } else { RELAY };
                (to, Remote::Stream { addr: addr(from), connection })
            }
            Remote::Relayed { .. } => panic!("relayed packets must be wrapped"),
        };
        let delay = match to {
            Remote::Udp(_) => MS * (10 + self.rng.below(3) as u32),
            _ => MS * 12,
        };
        self.sequence += 1;
        self.queue.insert((self.now + delay, self.sequence), (receiver, source, packet));
    }

    /// Everything that happens now, then waits for the next event.
    fn step(&mut self) {
        for n in 0..self.nodes.len() {
            while let Some((relay, task)) = self.nodes[n].next_task() {
                assert_eq!(self.nodes[n].relay_hosts(relay), ["relay.test:1"]);
                match task {
                    Task::Resolve => {
                        self.nodes[n].on_resolved(relay, vec![addr(RELAY)], self.now);
                    }
                    Task::ConnectTcp(a) => {
                        assert_eq!(a, addr(RELAY));
                        if self.relay_up {
                            self.connections += 1;
                            let connection = self.connections;
                            self.tcp.insert(connection, n);
                            let remote = Remote::Stream { addr: a, connection };
                            assert!(self.nodes[n].on_tcp_connected(relay, remote, self.now));
                        }
                    }
                }
            }
            let busy = self.busy;
            while let Some((to, p)) = self.nodes[n].poll(self.now, |_| !busy) {
                self.send(n, to, p);
            }
            for r in self.nodes[n].take_unused() {
                let Remote::Stream { connection, .. } = r else { panic!("{r} is not TCP") };
                assert_eq!(self.tcp.remove(&connection), Some(n));
            }
        }
        while let Some((to, p)) = self.relay.poll(self.now) {
            self.send(RELAY, to, p);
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
            if to != RELAY {
                self.nodes[to].receive(from, &packet, self.now);
            } else if self.relay_up {
                self.relay.receive(from, &packet, self.now);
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
            let mut restarts = 0;
            w.transfer((0, a), (1, b), 6 << 20, |w, received| {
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
        assert_eq!(w.tcp.is_empty(), udp_afterwards);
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
    w.assert_clean();
    // Found soon after it appears.
    w.nodes[0].connect(to.clone(), PROTOCOL, w.now).unwrap();
    w.run(5 * SECOND);
    let relay = (w.relay_addr(), vec![Access::Listed]);
    w.add(options(key, vec![relay]));
    w.wait(2 * SECOND, |w| w.nodes[0].poll_connect(to.node, PROTOCOL, Waker::noop())).unwrap();
}

#[test]
fn other_ways_are_tried() {
    let mut w = World::new(2, 8);
    // The first address is wrong, the second one leads to another node.
    let third = w.add(options(new_key(), vec![]));
    let wrong = NodeAddr::new(w.id(1)).with_direct(addr(100)).with_direct(addr(third));
    let mut right = wrong.clone().with_direct(addr(1));
    w.nodes.push(Engine::new(options(new_key(), vec![]), w.now).unwrap());
    let started = w.now;
    w.udp_to_relay = false;
    w.relay_up = false;
    w.connect(3, right.clone()).unwrap();
    assert!(w.now < started + 7 * SECOND, "took {:?}", w.now - started);
    // With a relay that does not work.
    right.relays.insert(w.relay_addr());
    w.nodes[0].connect(right.clone(), PROTOCOL, w.now).unwrap();
    w.wait(CONNECT_TIMEOUT, |w| w.nodes[0].poll_connect(right.node, PROTOCOL, Waker::noop()))
        .unwrap();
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
    assert_eq!(w.connect(1, w.by_relay(0).with_direct(addr(0))), Ok(b));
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
        w.run(SECOND);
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
            // Before it is forgotten, and after that.
            w.run(65 * SECOND);
        }
        w.run(60 * SECOND);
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
