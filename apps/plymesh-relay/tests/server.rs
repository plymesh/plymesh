//! The relay on real sockets, and the program itself.

mod common;
#[path = "common/server.rs"]
mod server;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use common::{Client, TOKEN, key, member};
use plymesh_proto::RelayAddress;
use plymesh_proto::carrier::{Decoder, Framing};
use plymesh_proto::control::{Access, Document, Refusal, ToRelay};
use plymesh_proto::identity::{NodeId, SecretKey};
use plymesh_proto::membership::{NetworkKey, RevocationList};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use server::{ANY_PORT, Relay, TempDir, config, free_port};

const LIMIT: Duration = Duration::from_secs(20);

enum Carrier {
    Udp(UdpSocket),
    Tcp(TcpStream, Decoder),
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
        Self::new(key, relay, Carrier::Tcp(stream, Framing::Tcp.decoder()))
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn step(&mut self) {
        for p in self.client.poll(self.now()) {
            match &mut self.carrier {
                Carrier::Udp(s) => drop(s.send(&p)),
                Carrier::Tcp(s, _) => drop(s.write_all(&Framing::Tcp.encode([p]).unwrap())),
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
                    decoder.push(&buf[..n]).unwrap();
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

/// Sends a request to the address for metrics, and returns the whole answer.
fn ask_for_metrics(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    s.write_all(request).unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn metrics_tell_how_much_is_used() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "[metrics]\nlisten = '127.0.0.1:0'");
    let addr = relay.metrics.unwrap();
    let mut a = Node::udp(key(), relay.id, relay.addr);
    let mut b = Node::tcp(key(), relay.id, relay.addr);
    let (at_a, at_b) = (a.token(), b.token());
    for _ in 0..10 {
        a.relay(at_a, at_b, &[0; 1200]);
        b.run("receiving", |c| !c.relayed.is_empty());
        b.client.relayed.clear();
    }
    a.relay(at_b, at_a, b"x");
    // Connections that never ask for anything do not prevent others from doing so.
    let _idle = [(); 5].map(|()| TcpStream::connect(addr).unwrap());
    let get = || ask_for_metrics(addr, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
    let started = Instant::now();
    let mut answer = get();
    while !answer.contains("misdirected_packets_total 1\n") && started.elapsed() < LIMIT {
        thread::sleep(Duration::from_millis(5));
        answer = get();
    }
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())), "{head}");
    let bytes = 10 * (1200 + plymesh_proto::Relayed::OVERHEAD);
    for line in [
        "misdirected_packets_total 1".into(),
        "sessions 2".into(),
        "stream_connections 1".into(),
        "limit_bytes_per_second 0".into(),
        "nodes{group=\"access\"} 2".into(),
        "max_nodes{group=\"access\"} 256".into(),
        "forwarded_packets_total{group=\"access\"} 10".into(),
        format!("forwarded_bytes_total{{group=\"access\"}} {bytes}"),
        "over_limit_packets_total{group=\"access\",limit=\"node\"} 0".into(),
        "congested_packets_total{transport=\"udp\"} 0".into(),
    ] {
        let line = format!("plymesh_relay_{line}");
        assert!(body.lines().any(|l| l == line), "{line} is not in\n{body}");
    }
    // Every value is described before, and only once.
    let mut described = Vec::new();
    for line in body.lines() {
        match line.strip_prefix("# TYPE ") {
            Some(t) => described.push(t.split(' ').next().unwrap().to_owned()),
            None if line.starts_with('#') => {}
            None => {
                let name = line.split(['{', ' ']).next().unwrap();
                assert_eq!(described.last().map(String::as_str), Some(name));
            }
        }
    }
    let count = described.len();
    described.sort_unstable();
    described.dedup();
    assert_eq!(described.len(), count);

    let other = ask_for_metrics(addr, b"GET / HTTP/1.1\r\n\r\n");
    assert!(other.starts_with("HTTP/1.1 404 "), "{other}");
    let other = ask_for_metrics(addr, b"POST /metrics HTTP/1.1\r\n\r\n");
    assert!(other.starts_with("HTTP/1.1 405 "), "{other}");
}

#[test]
fn metrics_tell_what_passes_between_relays() {
    let dirs = [(); 2].map(|()| TempDir::new());
    let metrics = "access = true\nrate_mbit = 80\n[metrics]\nlisten = '127.0.0.1:0'";
    let id = Relay::id_in(&dirs[1]);
    let first = format!("[[peer]]\nname = 'gz'\nid = '{id}'\n{metrics}");
    let first = Relay::start(&dirs[0], &first);
    let (id, addr) = (first.id, first.addr);
    let second = format!("[[peer]]\nname = 'hk'\naddress = '{id}@{addr}'\n{metrics}");
    let second = Relay::start(&dirs[1], &second);
    let mut a = Node::udp(key(), first.id, first.addr);
    let mut b = Node::tcp(key(), second.id, second.addr);
    let get = |r: &Relay| ask_for_metrics(r.metrics.unwrap(), b"GET /metrics HTTP/1.1\r\n\r\n");
    let wait_for = |relay: &Relay, name: &str, value: &str| {
        let line = format!("plymesh_relay_peer_{name}\"}} {value}");
        let started = Instant::now();
        while !get(relay).lines().any(|l| l == line) {
            assert!(started.elapsed() < LIMIT, "{line} is not in\n{}", get(relay));
            thread::sleep(Duration::from_millis(5));
        }
    };
    wait_for(&first, "up{peer=\"gz", "1");
    wait_for(&second, "up{peer=\"hk", "1");
    wait_for(&second, "limit_bytes_per_second{peer=\"hk", "10000000");
    let (at_a, at_b) = (a.token(), b.token());
    assert_ne!(at_a.relay(), at_b.relay());
    for _ in 0..10 {
        a.relay(at_a, at_b, &[0; 1200]);
        b.run("receiving", |c| !c.relayed.is_empty());
        b.client.relayed.clear();
    }
    wait_for(&first, "packets_total{peer=\"gz\",direction=\"sent", "10");
    wait_for(&second, "packets_total{peer=\"hk\",direction=\"received", "10");
    wait_for(&first, "packets_total{peer=\"gz\",direction=\"received", "0");
    drop(second);
    wait_for(&first, "up{peer=\"gz", "0");
}

#[test]
fn metrics_show_the_state_of_a_mesh() {
    let dirs = [(); 3].map(|()| TempDir::new());
    let ids = dirs.each_ref().map(Relay::id_in);
    let addrs = [(); 3].map(|()| free_port());
    let relay = |i: usize| {
        let (id, addr) = (ids[i], addrs[i]);
        format!("[[controller.relay]]\nname = 'r{i}'\naddress = '{id}@{addr}'\n")
    };
    let link = |between| format!("[[controller.link]]\nbetween = {between}\n");
    let controller = (0..3).map(relay).collect::<String>();
    let controller = controller + &link("['r0', 'r1']") + &link("['r1', 'r2']");
    let metrics = "access = true\n[metrics]\nlisten = '127.0.0.1:0'\n";
    let member = format!("[mesh]\ncontroller = '{}@{}'\n{metrics}", ids[0], addrs[0]);
    let first = Relay::start_at(&dirs[0], addrs[0], &format!("[mesh]\n{metrics}{controller}"));
    let others = [1, 2].map(|i| Relay::start_at(&dirs[i], addrs[i], &member));
    let get = |r: &Relay| ask_for_metrics(r.metrics.unwrap(), b"GET /metrics HTTP/1.1\r\n\r\n");
    let wait_for = |relay: &Relay, lines: &[&str]| {
        for line in lines {
            let line = format!("plymesh_relay_{line}");
            let started = Instant::now();
            while !get(relay).lines().any(|l| l == line) {
                assert!(started.elapsed() < LIMIT, "{line} is not in\n{}", get(relay));
                thread::sleep(Duration::from_millis(5));
            }
        }
    };
    let state = [
        "peer_up{peer=\"r2\"} 1",
        "peer_route{peer=\"r1\",through=\"\"} 0",
        "peer_route{peer=\"r2\",through=\"r1\"} 1",
        "transit_limit_bytes_per_second 0",
        "mesh_relay_up{relay=\"r0\"} 1",
        "mesh_relay_up{relay=\"r2\"} 1",
        "mesh_link_up{from=\"r0\",to=\"r1\"} 1",
        "mesh_link_up{from=\"r1\",to=\"r2\"} 1",
        "mesh_link_loss_ratio{from=\"r1\",to=\"r2\"} 0",
        "mesh_route{from=\"r0\",to=\"r2\",kind=\"main\",through=\"r1\"} 1",
    ];
    wait_for(&first, &state);
    assert!(!get(&others[0]).contains("relay_mesh_"));
    let mut a = Node::udp(key(), first.id, first.addr);
    let mut b = Node::udp(key(), others[1].id, others[1].addr);
    let (at_a, at_b) = (a.token(), b.token());
    a.relay(at_a, at_b, &[0; 1200]);
    b.run("receiving", |c| !c.relayed.is_empty());
    let bytes = 1200 + plymesh_proto::Relayed::OVERHEAD;
    let passed = [format!("transit_bytes_total {bytes}"), "transit_packets_total 1".into()];
    wait_for(&others[0], &passed.each_ref().map(String::as_str));
    wait_for(&first, &["transit_packets_total 0"]);
    // Its plan is on disk now.
    let [middle, last] = others;
    drop((first, last));
    wait_for(&middle, &["peer_up{peer=\"r0\"} 0", "peer_up{peer=\"r2\"} 0"]);
    drop(middle);
    let middle = Relay::start_at(&dirs[1], addrs[1], &member);
    let last = Relay::start_at(&dirs[2], addrs[2], &member);
    wait_for(&middle, &["peer_up{peer=\"r2\"} 1"]);
    drop(last);
}

#[test]
fn metrics_are_off_and_nonsense_is_no_problem() {
    let dir = TempDir::new();
    assert_eq!(Relay::start(&dir, "").metrics, None);
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "[metrics]\nlisten = '127.0.0.1:0'");
    let addr = relay.metrics.unwrap();
    for request in [&[b'a'; 20_000][..], &[0xff; 100], b"\r\n\r\n", b"GET\r\n\r\n"] {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(LIMIT)).unwrap();
        let _ = s.write_all(request);
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut answer = Vec::new();
        let _ = s.read_to_end(&mut answer);
        assert!(!answer.starts_with(b"HTTP/1.1 200"));
    }
    // More than may be connected at once. They have to leave soon.
    let _idle = [(); 20].map(|()| TcpStream::connect(addr).unwrap());
    let answer = ask_for_metrics(addr, b"GET /metrics?x=1 HTTP/1.0\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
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

/// A TLS connection of somebody who does not check the certificate.
fn tls(addr: SocketAddr) -> StreamOwned<ClientConnection, TcpStream> {
    #[derive(Debug)]
    struct Any(WebPkiSupportedAlgorithms);
    impl ServerCertVerifier for Any {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(m, c, d, &self.0)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(m, c, d, &self.0)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_schemes()
        }
    }
    let provider = default_provider();
    let any = Any(provider.signature_verification_algorithms);
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(any))
        .with_no_client_auth();
    let name = ServerName::try_from("relay.test").unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    StreamOwned::new(ClientConnection::new(Arc::new(config), name).unwrap(), stream)
}

fn answer_to(addr: SocketAddr, request: &str) -> String {
    let mut s = tls(addr);
    s.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    // Fails if the connection stays open after the answer.
    s.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn browsers_get_an_answer() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let answer = answer_to(relay.addr, "GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 404 "), "{answer}");
    // Too long to be a request.
    let mut s = tls(relay.addr);
    let _ = s.write_all(&[b'a'; 10_000]);
    assert!(!matches!(s.read(&mut [0; 1]), Ok(1..)));
}

#[test]
fn the_certificate_can_be_replaced() {
    let dir = TempDir::new();
    let made = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
    let pem = |name: &str, bytes: &[u8]| {
        let digits = base64(bytes);
        format!("-----BEGIN {name}-----\n{digits}\n-----END {name}-----\n")
    };
    fs::write(dir.0.join("cert.pem"), pem("CERTIFICATE", made.cert.der())).unwrap();
    fs::write(dir.0.join("key.pem"), pem("PRIVATE KEY", &made.signing_key.serialize_der()))
        .unwrap();
    let relay = Relay::start(&dir, "[tls]\ncertificate = 'cert.pem'\nkey = 'key.pem'");
    let mut s = tls(relay.addr);
    s.write_all(b"\r\n\r\n").unwrap();
    let _ = s.read(&mut [0; 1]).unwrap();
    assert_eq!(s.conn.peer_certificates().unwrap(), [made.cert.der().clone()]);
}

fn base64(bytes: &[u8]) -> String {
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits: Vec<_> = bytes.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)).collect();
    let six = |c: &[u8]| (0..6).fold(0, |n, i| n << 1 | c.get(i).copied().unwrap_or(0));
    let mut out: String = bits.chunks(6).map(|c| digits[six(c) as usize] as char).collect();
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// They cost processor time before the node has shown who it is.
#[test]
fn tls_connections_from_one_address_are_limited() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let works = |_: &usize| {
        let mut s = tls(relay.addr);
        s.write_all(b"\r\n\r\n").is_ok() && matches!(s.read(&mut [0; 1]), Ok(1))
    };
    let start = Instant::now();
    let allowed = (0..200).filter(works).count();
    let most = 64 + (start.elapsed().as_secs_f64() * 20.0) as usize + 1;
    assert!((64..=most).contains(&allowed), "{allowed} of {most}");
    // Others are not affected.
    Node::tcp(key(), relay.id, relay.addr).token();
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
    let config = config(&dir.0, ANY_PORT, &more);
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
    a.client.send(&ToRelay::Ping { nonce: 1, padding: 0 }, now);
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
    let config = config(&dir.0, ANY_PORT, "");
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
    let other = TempDir::new();
    let tls = "[tls]\ncertificate = 'none.pem'\nkey = 'none.pem'";
    let no_certificate = config(&other.0, ANY_PORT, tls);
    let bad = config(&dir.0, ANY_PORT, "nonsense = 1");
    for (args, expected) in [
        (vec![], "Usage"),
        (vec!["run"], "Usage"),
        (vec!["run", missing.to_str().unwrap()], "missing.toml"),
        (vec!["run", &bad], "nonsense"),
        (vec!["run", &no_certificate], "none.pem"),
    ] {
        let out = program(&args).output().unwrap();
        let shown = String::from_utf8(out.stderr).unwrap();
        assert!(!out.status.success() && shown.contains(expected), "{shown}");
    }
    let tokens = [(); 2].map(|()| program(&["token"]).output().unwrap().stdout);
    assert!(tokens[0].len() >= 64 && tokens[0] != tokens[1]);
}
