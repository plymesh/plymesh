//! The relay on real sockets, and the program itself.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, process, thread};

use common::{Client, TOKEN, key, member};
use plymesh_proto::RelayAddress;
use plymesh_proto::carrier::{FrameDecoder, encode_frame};
use plymesh_proto::control::{Access, Document, Refusal, ToRelay};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::membership::{NetworkKey, RevocationList};
use plymesh_relay::config::Config;
use plymesh_relay::server::Server;
use tokio::sync::oneshot;

const LIMIT: Duration = Duration::from_secs(20);

/// A directory that is removed at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("plymesh-relay-test-{}-{n}", process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &Path, more: &str) -> String {
    let token = str::from_utf8(TOKEN).unwrap();
    let path = dir.join("config.toml");
    let text = format!(
        "state_dir = 'state'\nlisten = ['127.0.0.1:0']\n[access]\ntokens = ['{token}']\n{more}"
    );
    fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

/// A relay in a thread of its own.
struct Relay {
    addr: SocketAddr,
    id: NodeId,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Relay {
    fn start(dir: &TempDir, more: &str) -> Self {
        let config = Config::load(config(&dir.0, more).as_ref()).unwrap();
        let (stop, stopped) = oneshot::channel();
        let (started, addr) = std::sync::mpsc::channel();
        let key_file = config.state_dir.join("relay.key");
        let thread = thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async move {
                let server = Server::new(&config).unwrap();
                started.send(server.local_addrs().unwrap()[0]).unwrap();
                server.run(async { drop(stopped.await) }).await;
            });
        });
        let addr = addr.recv().unwrap();
        let id = SecretKey::from_secret_str(&fs::read_to_string(key_file).unwrap()).unwrap();
        Self { addr, id: id.node_id(), stop: Some(stop), thread: Some(thread) }
    }

    fn stop(&mut self) {
        self.stop.take().map(|s| s.send(()));
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            self.stop.take().map(|s| s.send(()));
            let _ = t.join();
        }
    }
}

enum Carrier {
    Udp(UdpSocket),
    Tcp(TcpStream, FrameDecoder),
}

struct Node {
    client: Client,
    carrier: Carrier,
    start: Instant,
}

impl Node {
    fn new(key: Arc<SecretKey>, relay: NodeId, carrier: Carrier) -> Self {
        let mut n = Self {
            client: Client::new(key, relay, Duration::ZERO),
            carrier,
            start: Instant::now(),
        };
        n.run("connecting", |c| c.session.is_some());
        n
    }

    fn udp(key: Arc<SecretKey>, relay: NodeId, addr: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        Self::new(key, relay, Carrier::Udp(socket))
    }

    fn tcp(key: Arc<SecretKey>, relay: NodeId, addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        stream.set_nodelay(true).unwrap();
        Self::new(key, relay, Carrier::Tcp(stream, FrameDecoder::default()))
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn step(&mut self) {
        for p in self.client.poll(self.now()) {
            match &mut self.carrier {
                Carrier::Udp(s) => drop(s.send(&p)),
                Carrier::Tcp(s, _) => drop(s.write_all(&encode_frame(&p).unwrap())),
            }
        }
        let mut buf = [0; 65536];
        let now = self.now();
        match &mut self.carrier {
            Carrier::Udp(s) => {
                if let Ok(n) = s.recv(&mut buf) {
                    self.client.receive(&buf[..n], now);
                }
            }
            Carrier::Tcp(s, decoder) => {
                if let Ok(n) = s.read(&mut buf) {
                    decoder.push(&buf[..n]);
                    while let Some(p) = decoder.next_packet().unwrap() {
                        self.client.receive(&p, now);
                    }
                }
            }
        }
    }

    fn run(&mut self, what: &str, done: impl Fn(&Client) -> bool) {
        let start = Instant::now();
        while !done(&self.client) {
            assert!(start.elapsed() < LIMIT, "{what} took too long");
            self.step();
        }
    }

    fn result(&mut self, request: u32) -> Result<RelayAddress, Refusal> {
        self.run("waiting for an answer", |c| c.answer(request).is_some());
        self.client.registered(request).ok_or_else(|| self.client.refused(request).unwrap())
    }

    fn token(&mut self) -> RelayAddress {
        let request = self.client.register(Access::Token(TOKEN.to_vec()), self.now());
        self.result(request).unwrap()
    }

    fn join(&mut self, certificate: &[u8]) -> Result<RelayAddress, Refusal> {
        let request = self.client.upload(Document::Certificate, certificate, self.now());
        self.result(request)
    }

    fn relay(&mut self, from: RelayAddress, to: RelayAddress, packet: &[u8]) {
        self.client.relay(from, to, packet);
        self.step();
    }
}

fn unix_time() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn certificate(network: &NetworkKey, node: NodeId, serial: u64) -> Vec<u8> {
    let mut m = member(node, serial);
    (m.not_before, m.not_after) = (unix_time() - 10, unix_time() + 1000);
    network.admit(&m).unwrap()
}

#[test]
fn udp_and_tcp_nodes_exchange_packets() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let mut a = Node::udp(key(), relay.id, relay.addr);
    let mut b = Node::tcp(key(), relay.id, relay.addr);
    let (at_a, at_b) = (a.token(), b.token());
    for i in 0..100 {
        let packet = vec![i; 1200];
        a.relay(at_a, at_b, &packet);
        b.run("receiving", |c| !c.relayed.is_empty());
        assert_eq!(b.client.relayed.pop().unwrap(), (at_a, packet.clone()));
        b.relay(at_b, at_a, &packet);
        a.run("receiving", |c| !c.relayed.is_empty());
        assert_eq!(a.client.relayed.pop().unwrap(), (at_b, packet));
    }
}

#[test]
fn identity_and_revocations_survive_a_restart() {
    let network = NetworkKey::generate().unwrap();
    let networks = format!("[[network]]\nid = '{}'", network.id());
    let dir = TempDir::new();
    let mut relay = Relay::start(&dir, &networks);
    let (key_a, key_b) = (key(), key());
    let cert = |k: &SecretKey| certificate(&network, k.node_id(), 1);

    let mut a = Node::udp(key_a.clone(), relay.id, relay.addr);
    let mut b = Node::tcp(key_b.clone(), relay.id, relay.addr);
    let at_a = a.join(&cert(&key_a)).unwrap();
    b.join(&cert(&key_b)).unwrap();
    let revoked = [(key_b.node_id(), 1)].into();
    let list = network.revoke(&RevocationList { sequence: 1, revoked }).unwrap();
    let request = a.client.upload(Document::RevocationList, &list, a.now());
    a.run("revoking", |c| c.answer(request).is_some());

    let id = relay.id;
    relay.stop();
    for n in [&mut a, &mut b] {
        n.run("shutting down", |c| c.closed.is_some());
    }
    let relay = Relay::start(&dir, &networks);
    assert_eq!(relay.id, id);
    let mut a = Node::udp(key_a.clone(), relay.id, relay.addr);
    let mut b = Node::tcp(key_b.clone(), relay.id, relay.addr);
    assert_eq!(a.join(&cert(&key_a)), Ok(at_a));
    assert_eq!(b.join(&cert(&key_b)), Err(Refusal::Revoked));
}

/// Packets for a client that does not read are dropped, and nobody else notices.
#[test]
fn a_slow_client_does_not_hold_up_others() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "[limits]\nnode_rate_mbit = 0");
    let mut a = Node::udp(key(), relay.id, relay.addr);
    let mut b = Node::udp(key(), relay.id, relay.addr);
    let mut slow = Node::tcp(key(), relay.id, relay.addr);
    let (at_a, at_b, at_slow) = (a.token(), b.token(), slow.token());
    // More than the queue and the buffers of the system can hold.
    let Carrier::Udp(socket) = &a.carrier else { unreachable!() };
    let packet = plymesh_proto::Relayed { destination: at_slow, source: at_a, packet: &[0; 1200] };
    let packet = packet.encode().unwrap();
    for i in 0..30_000 {
        let _ = socket.send(&packet);
        if i % 100 == 0 {
            thread::sleep(Duration::from_millis(1));
        }
    }
    let start = Instant::now();
    a.relay(at_a, at_b, b"still there?");
    b.run("receiving", |c| !c.relayed.is_empty());
    assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());

    // When it reads again, it is still connected and gets part of the packets.
    let last = plymesh_proto::Relayed { destination: at_slow, source: at_a, packet: b"last" };
    let last = last.encode().unwrap();
    let begin = Instant::now();
    while !slow.client.relayed.iter().any(|r| r.1 == b"last") {
        assert!(begin.elapsed() < LIMIT, "the slow client gets nothing any more");
        let Carrier::Udp(socket) = &a.carrier else { unreachable!() };
        let _ = socket.send(&last);
        slow.step();
    }
    let received = slow.client.relayed.len();
    assert!(received < 25_000, "{received}: nothing was dropped");
}

#[test]
fn unused_and_broken_connections_are_closed() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let closed = |mut s: TcpStream| {
        let start = Instant::now();
        s.set_read_timeout(Some(LIMIT)).unwrap();
        // Either the end of the stream or an error, but not a timeout.
        let _ = s.read(&mut [0; 16]);
        assert!(start.elapsed() < LIMIT);
        start.elapsed()
    };
    let mut broken = TcpStream::connect(relay.addr).unwrap();
    broken.write_all(&[0xff; 100]).unwrap();
    assert!(closed(broken) < Duration::from_secs(2));
    let took = closed(TcpStream::connect(relay.addr).unwrap());
    assert!(took > Duration::from_secs(8), "{took:?}");
}

#[test]
fn connections_from_one_address_are_limited() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let streams: Vec<_> = (0..70).map(|_| TcpStream::connect(relay.addr).unwrap()).collect();
    streams.iter().for_each(|s| s.set_nonblocking(true).unwrap());
    let is_open = |mut s: &TcpStream| matches!(s.read(&mut [0; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
    let count = || streams.iter().filter(|s| is_open(s)).count();
    let start = Instant::now();
    while count() > 64 {
        // Sooner than unused connections are closed.
        assert!(start.elapsed() < Duration::from_secs(8), "too many connections");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(count(), 64);
    drop(streams);
    thread::sleep(Duration::from_millis(200));
    Node::tcp(key(), relay.id, relay.addr).token();
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_key() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let _relay = Relay::start(&dir, "");
    let mode = |p: &str| fs::metadata(dir.0.join(p)).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode("state"), mode("state/relay.key")), (0o700, 0o600));
}

// The program

fn program(args: &[&str]) -> Command {
    // The variable allows running these tests on another machine than built them.
    let path = env::var_os("CARGO_BIN_EXE_plymesh-relay");
    let mut c = Command::new(path.unwrap_or(env!("CARGO_BIN_EXE_plymesh-relay").into()));
    c.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Everything goes through the log at the most detailed level.
#[test]
fn the_log_contains_no_secrets() {
    let network = NetworkKey::generate().unwrap();
    let dir = TempDir::new();
    let more = format!("[log]\nfilter = 'trace'\n[[network]]\nid = '{}'", network.id());
    let config = config(&dir.0, &more);
    let id = program(&["id", &config]).output().unwrap();
    assert!(id.status.success());
    let id: NodeId = str::from_utf8(&id.stdout).unwrap().trim().parse().unwrap();

    let mut child = Running(program(&["run", &config]).spawn().unwrap());
    let mut lines = BufReader::new(child.0.stderr.take().unwrap()).lines();
    let mut log = String::new();
    let addr = loop {
        let line = lines.next().expect("the relay ended").unwrap();
        log += &line;
        if let Some((_, addr)) = line.split_once("address=") {
            break addr.trim().parse().unwrap();
        }
    };
    assert!(log.contains(&id.to_string()));
    let rest = thread::spawn(move || lines.map_while(Result::ok).collect::<String>());

    let mut a = Node::udp(key(), id, addr);
    let mut b = Node::tcp(key(), id, addr);
    let (at_a, at_b) = (a.token(), b.token());
    let wrong = Access::Token(b"a wrong but secret token".to_vec());
    let request = a.client.register(wrong, a.now());
    assert_eq!(a.result(request), Err(Refusal::NotAllowed));
    let node = a.client.node();
    a.join(&certificate(&network, node, 1)).unwrap();
    a.relay(at_a, at_b, b"private payload");
    b.run("receiving", |c| !c.relayed.is_empty());
    let now = a.now();
    a.client.send(&ToRelay::Ping { nonce: 1 }, now);
    a.step();
    drop(child);

    log += &rest.join().unwrap();
    assert!(log.contains(&node.to_string()), "{log}");
    let key_text = fs::read_to_string(dir.0.join("state/relay.key")).unwrap();
    let as_list = |b: &[u8]| format!("{b:?}").trim_matches(['[', ']']).to_owned();
    for secret in [TOKEN, b"a wrong but secret token", b"private payload"] {
        assert!(!log.contains(str::from_utf8(secret).unwrap()));
        assert!(!log.contains(&as_list(secret)));
    }
    assert!(!log.contains(key_text.trim()));
}

#[cfg(unix)]
#[test]
fn the_program_ends_in_order_when_asked_to() {
    let dir = TempDir::new();
    let config = config(&dir.0, "");
    let mut child = Running(program(&["run", &config]).spawn().unwrap());
    let mut lines = BufReader::new(child.0.stderr.take().unwrap()).lines();
    let addr = loop {
        let line = lines.next().unwrap().unwrap();
        if let Some((_, addr)) = line.split_once("address=") {
            break addr.trim().parse().unwrap();
        }
    };
    let id = program(&["id", &config]).output().unwrap().stdout;
    let id = str::from_utf8(&id).unwrap().trim().parse().unwrap();
    let mut nodes = [Node::udp(key(), id, addr), Node::tcp(key(), id, addr)];
    for n in &mut nodes {
        n.token();
    }
    let pid = child.0.id().to_string();
    assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    for n in &mut nodes {
        n.run("shutting down", |c| c.closed.is_some());
    }
    assert!(child.0.wait().unwrap().success());
}

#[test]
fn mistakes_end_the_program_with_a_message() {
    let dir = TempDir::new();
    let missing = dir.0.join("missing.toml");
    let bad = config(&dir.0, "nonsense = 1");
    for (args, expected) in [
        (vec![], "Usage"),
        (vec!["run"], "Usage"),
        (vec!["run", missing.to_str().unwrap()], "missing.toml"),
        (vec!["run", &bad], "nonsense"),
    ] {
        let out = program(&args).output().unwrap();
        let shown = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success() && shown.contains(expected), "{shown}");
    }
    let tokens = [(); 2].map(|()| program(&["token"]).output().unwrap().stdout);
    assert!(tokens[0].len() >= 64 && tokens[0] != tokens[1]);
}
