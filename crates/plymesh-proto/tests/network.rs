//! Complete nodes on a simulated network and on real sockets, using only the public
//! interface.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use plymesh_proto::attempt::{Attempt, AttemptId, TIMEOUT};
use plymesh_proto::carrier::{Decoder, Framing, Remote};
use plymesh_proto::handshake::{Config, Decision, Established, Purpose};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::listener::{Limits, Listener, reset};
use plymesh_proto::session::{Event, PathId, Session, destination};
use plymesh_proto::simultaneous::{Action, Actions, GRACE, Resolver};
use plymesh_proto::{MAX_PACKET, Time};

const MS: Duration = Duration::from_millis(1);
const START: Time = Duration::from_secs(1000);

struct Active {
    session: Session,
    path: PathId,
    remote: Remote,
}

/// A node that connects to and accepts one particular peer.
struct Node {
    remote: Remote,
    key: Arc<SecretKey>,
    peer: NodeId,
    config: Config,
    listener: Listener,
    attempts: Vec<(Remote, Attempt)>,
    resolver: Arc<Mutex<Resolver>>,
    sessions: HashMap<AttemptId, Active>,
    spares: Vec<(AttemptId, Time)>,
    grace: Option<Time>,
    outgoing: Vec<(Remote, Vec<u8>)>,
    received: Vec<Vec<u8>>,
}

impl Node {
    fn new(remote: Remote, key: Arc<SecretKey>, peer: NodeId, limits: Limits) -> Self {
        let config = Config::new(key.clone(), Purpose::EndToEnd, b"test/1").unwrap();
        let resolver = Arc::new(Mutex::new(Resolver::new(&key.node_id(), &peer)));
        let r = resolver.clone();
        let accept = Arc::new(move |id, from: &NodeId, _: &[u8]| match *from == peer {
            true => Decision::Accept(r.lock().unwrap().on_inbound(id)),
            false => Decision::Reject,
        });
        Self {
            remote,
            key,
            peer,
            listener: Listener::new(config.clone(), limits, accept).unwrap(),
            config,
            attempts: Vec::new(),
            resolver,
            sessions: HashMap::new(),
            spares: Vec::new(),
            grace: None,
            outgoing: Vec::new(),
            received: Vec::new(),
        }
    }

    fn connect(&mut self, to: Remote, now: Time) {
        let attempt = Attempt::connect(self.config.clone(), self.peer, now).unwrap();
        if self.resolver.lock().unwrap().connect(attempt.id()) {
            self.attempts.push((to, attempt));
        }
    }

    fn active(&self) -> Option<AttemptId> {
        self.resolver.lock().unwrap().active()
    }

    fn send(&mut self, data: &[u8], now: Time) {
        let s = self.active().and_then(|id| self.sessions.get_mut(&id)).unwrap();
        self.outgoing.push((s.remote, s.session.seal(s.path, data, now).unwrap()));
    }

    fn add(&mut self, id: AttemptId, established: Established, remote: Remote) {
        assert_eq!(established.peer, self.peer);
        let mut session = established.session;
        let path = session.open_path().unwrap();
        self.sessions.insert(id, Active { session, path, remote });
    }

    fn act(&mut self, actions: Actions, now: Time) {
        for (id, action) in actions {
            let Some(s) = self.sessions.get_mut(&id) else { continue };
            match action {
                Action::Signal(signal) => s.session.signal(signal, now),
                Action::Close => s.session.close(0),
            }
        }
    }

    fn receive(&mut self, from: Remote, packet: &[u8], now: Time) {
        if let Some(local) = destination(packet) {
            let found = self.sessions.iter_mut().find(|(_, s)| s.session.local_id() == local);
            let Some((&id, s)) = found else {
                self.outgoing.extend(reset(&self.key, packet).map(|p| (from, p)));
                return;
            };
            let Ok(received) = s.session.open(packet, now) else { return };
            match received.event {
                Event::Data(d) => self.received.push(d),
                Event::Signal(signal) => {
                    let actions = self.resolver.lock().unwrap().on_signal(id, signal);
                    self.act(actions, now);
                }
                Event::Closed(_) => self.resolver.lock().unwrap().on_closed(id),
                Event::None => {}
            }
            return;
        }
        for (id, s) in &mut self.sessions {
            if s.session.on_reset(packet) {
                self.resolver.lock().unwrap().on_closed(*id);
                return;
            }
        }
        if let Some(a) = self.listener.receive(from, packet, now) {
            self.add(a.attempt, a.established, a.remote);
            self.grace = Some(now + GRACE);
            self.spares.push((a.attempt, now + TIMEOUT + TIMEOUT / 5));
        }
        for i in 0..self.attempts.len() {
            let (remote, attempt) = &mut self.attempts[i];
            let (remote, id) = (*remote, attempt.id());
            if let Some(e) = attempt.receive(packet, now).unwrap() {
                let standing = e.standing;
                self.add(id, e, remote);
                let actions = self.resolver.lock().unwrap().on_completed(id, standing);
                self.act(actions, now);
            }
        }
    }

    fn poll(&mut self, now: Time) -> Vec<(Remote, Vec<u8>)> {
        let mut failed = Vec::new();
        self.attempts.retain(|(_, a)| {
            let expired = a.is_expired(now);
            if expired && !a.is_done() {
                failed.push(a.id());
            }
            !expired
        });
        for id in failed {
            let actions = self.resolver.lock().unwrap().on_failed(id);
            self.act(actions, now);
        }
        if self.grace.take_if(|at| now >= *at).is_some() {
            let actions = self.resolver.lock().unwrap().on_grace();
            self.act(actions, now);
        }
        let mut expired = Vec::new();
        for (id, _) in self.spares.extract_if(.., |(_, at)| now >= *at) {
            expired.extend(self.resolver.lock().unwrap().on_inbound_expired(id));
        }
        self.act(expired, now);
        let mut out = std::mem::take(&mut self.outgoing);
        out.extend(std::iter::from_fn(|| self.listener.poll(now)));
        for (remote, a) in &mut self.attempts {
            out.extend(std::iter::from_fn(|| a.poll(now)).map(|p| (*remote, p)));
        }
        for s in self.sessions.values_mut() {
            while let Some(p) = s.session.poll(s.path, now).unwrap() {
                out.push((s.remote, p));
            }
        }
        out
    }

    fn wakeup(&self) -> Option<Time> {
        let attempts = self.attempts.iter().map(|(_, a)| a.next_wakeup());
        let sessions = self.sessions.values().filter_map(|s| s.session.next_wakeup());
        attempts
            .chain(sessions)
            .chain(self.spares.iter().map(|s| s.1))
            .chain(self.grace)
            .chain(self.listener.next_wakeup())
            .min()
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

#[derive(Clone, Copy)]
struct Link {
    loss: u64,
    duplicate: u64,
    delay: (u64, u64),
}

const CLEAN: Link = Link { loss: 0, duplicate: 0, delay: (50, 50) };
const LOSSY: Link = Link { loss: 30, duplicate: 10, delay: (20, 80) };

/// Arrival, order, source, destination, packet.
type Delivery = (Time, u64, Remote, Remote, Vec<u8>);

struct Net {
    now: Time,
    rng: Rng,
    link: Link,
    order: u64,
    queue: BinaryHeap<Reverse<Delivery>>,
}

impl Net {
    fn new(seed: u64, link: Link) -> Self {
        Self { now: START, rng: Rng(seed), link, order: 0, queue: BinaryHeap::new() }
    }

    fn send(&mut self, from: Remote, to: Remote, packet: &[u8]) {
        assert!(packet.len() <= MAX_PACKET);
        for _ in 0..1 + u8::from(self.rng.below(100) < self.link.duplicate) {
            if self.rng.below(100) < self.link.loss {
                continue;
            }
            let (min, max) = self.link.delay;
            let at = self.now + MS * (min + self.rng.below(max - min + 1)) as u32;
            self.order += 1;
            self.queue.push(Reverse((at, self.order, from, to, packet.to_vec())));
        }
    }

    /// Runs until `done`, and returns the time that took, unless it exceeds `limit`.
    fn run(
        &mut self,
        nodes: &mut [Node; 2],
        limit: Duration,
        done: impl Fn(&[Node; 2]) -> bool,
    ) -> Option<Duration> {
        let start = self.now;
        loop {
            for n in nodes.iter_mut() {
                for (to, packet) in n.poll(self.now) {
                    self.send(n.remote, to, &packet);
                }
            }
            if done(nodes) {
                return Some(self.now - start);
            }
            let arrival = self.queue.peek().map(|Reverse(e)| e.0);
            // A timer can be in the past if its owner may not send yet.
            let timer = nodes.iter().filter_map(Node::wakeup).min().map(|t| t.max(self.now + MS));
            let next = arrival.into_iter().chain(timer).min()?;
            if next > start + limit {
                self.now = start + limit;
                return None;
            }
            self.now = next;
            while self.queue.peek().is_some_and(|Reverse(e)| e.0 <= self.now) {
                let Reverse((_, _, from, to, packet)) = self.queue.pop().unwrap();
                if let Some(n) = nodes.iter_mut().find(|n| n.remote == to) {
                    n.receive(from, &packet, self.now);
                }
            }
        }
    }
}

fn key() -> Arc<SecretKey> {
    Arc::new(SecretKey::generate().unwrap())
}

fn udp(n: u8) -> Remote {
    Remote::Udp(SocketAddr::from(([10, 0, 0, n], 4000)))
}

fn nodes_at(remotes: [Remote; 2], limits: Limits) -> [Node; 2] {
    let (a, b) = (key(), key());
    let (ida, idb) = (a.node_id(), b.node_id());
    [Node::new(remotes[0], a, idb, limits), Node::new(remotes[1], b, ida, limits)]
}

fn nodes() -> [Node; 2] {
    nodes_at([udp(1), udp(2)], Limits::default())
}

fn agreed(n: &[Node; 2]) -> bool {
    n[0].active().is_some() && n[0].active() == n[1].active()
}

fn assert_exchanges_data(net: &mut Net, nodes: &mut [Node; 2]) {
    for from in [0, 1] {
        let before = nodes[1 - from].received.len();
        for _ in 0..40 {
            nodes[from].send(b"hello", net.now);
        }
        net.run(nodes, Duration::from_secs(1), |_| false);
        assert!(nodes[1 - from].received[before..].contains(&b"hello".to_vec()));
    }
}

#[test]
fn clean_link_takes_two_round_trips() {
    let mut n = nodes();
    let mut net = Net::new(1, CLEAN);
    n[0].connect(udp(2), net.now);
    let took = net.run(&mut n, TIMEOUT, |n| n[0].active().is_some()).unwrap();
    assert_eq!(took, 200 * MS, "the round trip time is 100 ms");
    net.run(&mut n, TIMEOUT, agreed).unwrap();
    assert_exchanges_data(&mut net, &mut n);
}

#[test]
fn connects_under_heavy_loss() {
    for limits in [Limits::default(), Limits { unverified: 0, ..Default::default() }] {
        for seed in 0..100 {
            let mut n = nodes_at([udp(1), udp(2)], limits);
            let mut net = Net::new(seed, LOSSY);
            n[0].connect(udp(2), net.now);
            assert!(net.run(&mut n, TIMEOUT, agreed).is_some(), "seed {seed} timed out");
            assert_exchanges_data(&mut net, &mut n);
        }
    }
}

/// A relay may join a TCP connection on one side with UDP on the other.
#[test]
fn connects_across_carriers_of_different_kinds() {
    let tcp = Remote::Stream { addr: SocketAddr::from(([10, 0, 0, 3], 443)), connection: 1 };
    for from in [0, 1] {
        let mut n = nodes_at([tcp, udp(2)], Limits::default());
        let mut net = Net::new(3, LOSSY);
        let to = n[1 - from].remote;
        n[from].connect(to, net.now);
        net.run(&mut n, TIMEOUT, agreed).unwrap();
        assert_exchanges_data(&mut net, &mut n);
    }
}

#[test]
fn simultaneous_connects_converge_under_loss() {
    for seed in 0..500 {
        let mut n = nodes();
        let mut net = Net::new(seed, LOSSY);
        n[0].connect(udp(2), net.now);
        // The second node follows after 0 to 400 ms.
        net.run(&mut n, MS * (seed % 9 * 50) as u32, |_| false);
        n[1].connect(udp(1), net.now);
        assert!(net.run(&mut n, TIMEOUT, agreed).is_some(), "seed {seed}");
        let settled = n[0].active();
        net.run(&mut n, 2 * TIMEOUT, |_| false);
        assert!(agreed(&n) && n[0].active() == settled, "seed {seed} changed its mind");
        // No other session is left in use.
        for node in &n {
            let open = node.sessions.values().filter(|s| !s.session.is_closed(net.now)).count();
            assert_eq!(open, 1, "seed {seed}");
        }
        assert_exchanges_data(&mut net, &mut n);
    }
}

#[test]
fn simultaneous_connect_survives_one_dead_direction() {
    for dead in [0, 1] {
        let mut n = nodes();
        let mut net = Net::new(7, CLEAN);
        n[dead].connect(udp(99), net.now);
        let to = n[dead].remote;
        n[1 - dead].connect(to, net.now);
        let took = net.run(&mut n, TIMEOUT, agreed).expect("never converged");
        assert!(took < 2 * GRACE, "{took:?}");
    }
}

#[test]
fn restarted_node_is_noticed_and_reconnected() {
    let mut n = nodes();
    let mut net = Net::new(5, CLEAN);
    n[0].connect(udp(2), net.now);
    net.run(&mut n, TIMEOUT, agreed).unwrap();
    n[1] = Node::new(udp(2), n[1].key.clone(), n[1].peer, Limits::default());
    n[0].send(b"are you there?", net.now);
    let took = net.run(&mut n, TIMEOUT, |n| n[0].active().is_none()).unwrap();
    assert_eq!(took, 100 * MS, "one round trip");
    n[0].connect(udp(2), net.now);
    net.run(&mut n, TIMEOUT, agreed).unwrap();
    assert_exchanges_data(&mut net, &mut n);
}

// Real sockets

const LIMIT: Duration = Duration::from_secs(10);

fn data(listener: &mut Option<Established>, packet: &[u8], now: Time) -> bool {
    let Some(e) = listener else { return false };
    matches!(e.session.open(packet, now), Ok(r) if r.event == Event::Data(b"hi".to_vec()))
}

fn accept_all(key: Arc<SecretKey>) -> Listener {
    use plymesh_proto::handshake::Standing;
    let config = Config::new(key, Purpose::EndToEnd, b"test/1").unwrap();
    let accept = Arc::new(|_, _: &NodeId, _: &[u8]| Decision::Accept(Standing::Idle));
    Listener::new(config, Limits::default(), accept).unwrap()
}

/// Connects `send`/`receive` to the server until a message has been sent through.
fn client(
    target: NodeId,
    start: Instant,
    mut send: impl FnMut(&[u8]),
    mut receive: impl FnMut() -> Vec<Vec<u8>>,
) {
    let config = Config::new(key(), Purpose::EndToEnd, b"test/1").unwrap();
    let mut attempt = Attempt::connect(config, target, start.elapsed()).unwrap();
    loop {
        assert!(!attempt.is_expired(start.elapsed()));
        std::iter::from_fn(|| attempt.poll(start.elapsed())).for_each(|p| send(&p));
        for packet in receive() {
            if let Some(mut e) = attempt.receive(&packet, start.elapsed()).unwrap() {
                let path = e.session.open_path().unwrap();
                for _ in 0..5 {
                    send(&e.session.seal(path, b"hi", start.elapsed()).unwrap());
                }
                return;
            }
        }
    }
}

#[test]
fn works_over_udp_sockets() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let (server_key, start) = (key(), Instant::now());
    let target = server_key.node_id();
    let thread = std::thread::spawn(move || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(10 * MS)).unwrap();
        let send = |p: &[u8]| assert_eq!(socket.send_to(p, addr).unwrap(), p.len());
        client(target, start, send, || {
            let mut buf = [0; 2048];
            let received = socket.recv_from(&mut buf);
            received.map(|(n, _)| buf[..n].to_vec()).into_iter().collect()
        });
    });
    server.set_read_timeout(Some(10 * MS)).unwrap();
    let (mut listener, mut established, mut buf) = (accept_all(server_key), None, [0; 2048]);
    loop {
        assert!(start.elapsed() < LIMIT);
        while let Some((to, p)) = listener.poll(start.elapsed()) {
            server.send_to(&p, to.addr().unwrap()).unwrap();
        }
        let Ok((n, from)) = server.recv_from(&mut buf) else { continue };
        if data(&mut established, &buf[..n], start.elapsed()) {
            break;
        }
        let accepted = listener.receive(Remote::Udp(from), &buf[..n], start.elapsed());
        established = accepted.map(|a| a.established).or(established);
    }
    thread.join().unwrap();
}

fn read_packets(stream: &mut TcpStream, decoder: &mut Decoder) -> Vec<Vec<u8>> {
    let mut buf = [0; 700];
    if let Ok(n) = stream.read(&mut buf) {
        decoder.push(&buf[..n]).unwrap();
    }
    std::iter::from_fn(|| decoder.next_packet().unwrap()).collect()
}

#[test]
fn works_over_tcp_sockets() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    let (server_key, start) = (key(), Instant::now());
    let target = server_key.node_id();
    let thread = std::thread::spawn(move || {
        let mut reader = TcpStream::connect(addr).unwrap();
        reader.set_read_timeout(Some(10 * MS)).unwrap();
        let mut writer = reader.try_clone().unwrap();
        let mut decoder = Framing::Tcp.decoder();
        let send =
            |p: &[u8]| writer.write_all(&Framing::Tcp.encode([p.to_vec()]).unwrap()).unwrap();
        client(target, start, send, || read_packets(&mut reader, &mut decoder));
    });
    let (mut stream, from) = server.accept().unwrap();
    stream.set_read_timeout(Some(10 * MS)).unwrap();
    let remote = Remote::Stream { addr: from, connection: 1 };
    let (mut listener, mut established) = (accept_all(server_key), None);
    let mut decoder = Framing::Tcp.decoder();
    'done: loop {
        assert!(start.elapsed() < LIMIT);
        while let Some((_, p)) = listener.poll(start.elapsed()) {
            stream.write_all(&Framing::Tcp.encode([p]).unwrap()).unwrap();
        }
        for p in read_packets(&mut stream, &mut decoder) {
            if data(&mut established, &p, start.elapsed()) {
                break 'done;
            }
            let accepted = listener.receive(remote, &p, start.elapsed());
            established = accepted.map(|a| a.established).or(established);
        }
    }
    thread.join().unwrap();
}
