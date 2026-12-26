//! Nodes that use the relay through the library.

mod common;
#[path = "common/server.rs"]
mod server;

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA256};
use common::TOKEN;
use plymesh::proto::invite::{Invitation, InviteSecret};
use plymesh::proto::membership::{Member, NetworkKey, RevocationList};
use plymesh::{
    Access, ConnectError, Connection, Endpoint, Line, MAX_DATAGRAM, NodeAddr, Notice, Policy,
    Protection, Proxy, Refusal, RelayAddr, RelayState, Route, SecretKey, StreamError, Tier,
};
use server::{Relay, TempDir, free_port};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const PROTOCOL: &[u8] = b"test/1";
const LIMIT: Duration = Duration::from_secs(30);
const NO_LIMIT: &str = "[limits]\nnode_rate_mbit = 0";

fn token() -> Access {
    Access::Token(String::from_utf8(TOKEN.to_vec()).unwrap())
}

fn relay_addr(relay: &Relay) -> RelayAddr {
    RelayAddr::new(relay.id, relay.addr.to_string())
}

fn endpoint(relay: RelayAddr, access: Access) -> Endpoint {
    let builder = Endpoint::builder().protocol(PROTOCOL).relay(relay, access);
    builder.relay_only().start().unwrap()
}

async fn pair(relay: &RelayAddr) -> ([Endpoint; 2], [Connection; 2]) {
    let ends = [(); 2].map(|()| endpoint(relay.clone(), token()));
    // Without waiting for the other one to be online.
    let ab = timeout(LIMIT, ends[0].connect(ends[1].node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = ends[1].accept().await.unwrap();
    assert_eq!(ab.route(), Route::Relay(relay.node));
    (ends, [ab, ba])
}

/// What a network lets through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Allowed {
    Tcp,
    /// Connections that start like TLS. Nothing arrives on others.
    Tls,
}

/// How connections over TCP get to the relay.
#[derive(Clone)]
enum Way {
    Direct,
    /// With this before everything else.
    Front(SocketAddr, &'static [u8]),
    #[cfg(unix)]
    Unix(std::path::PathBuf, &'static [u8]),
}

trait Pipe: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Pipe for T {}

impl Way {
    async fn connect(&self, relay: SocketAddr) -> Box<dyn Pipe> {
        let (mut stream, header): (Box<dyn Pipe>, _) = match self {
            Self::Direct => return Box::new(TcpStream::connect(relay).await.unwrap()),
            Self::Front(addr, header) => {
                (Box::new(TcpStream::connect(addr).await.unwrap()), header)
            }
            #[cfg(unix)]
            Self::Unix(path, header) => {
                (Box::new(tokio::net::UnixStream::connect(path).await.unwrap()), header)
            }
        };
        stream.write_all(header).await.unwrap();
        stream
    }
}

/// A network between nodes and the relay.
struct Network {
    /// The relay's address in it.
    relay: RelayAddr,
    /// Whether it lets UDP through, too.
    udp: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
}

impl Network {
    async fn new(relay: &Relay, allowed: Allowed) -> Self {
        Self::with(relay, allowed, Way::Direct).await
    }

    async fn with(relay: &Relay, allowed: Allowed, way: Way) -> Self {
        let (listener, socket) = loop {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(s) = UdpSocket::bind(listener.local_addr().unwrap()).await {
                break (listener, Arc::new(s));
            }
        };
        let (addr, target): (SocketAddr, _) = (listener.local_addr().unwrap(), relay.addr);
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        tokio::spawn(async move {
            while let Ok((mut inside, _)) = listener.accept().await {
                let (count, way) = (count.clone(), way.clone());
                tokio::spawn(async move {
                    let mut first = [0];
                    inside.peek(&mut first).await.unwrap();
                    if allowed == Allowed::Tls && first[0] != 22 {
                        return sleep(LIMIT).await;
                    }
                    let mut outside = way.connect(target).await;
                    count.fetch_add(1, Ordering::Relaxed);
                    let _ = copy_bidirectional(&mut inside, &mut outside).await;
                    count.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
        let udp = Arc::new(AtomicBool::new(false));
        let open = udp.clone();
        tokio::spawn(async move {
            let mut outside: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buf = [0; 2000];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buf).await else { continue };
                if !open.load(Ordering::Relaxed) {
                    continue;
                }
                if let Entry::Vacant(e) = outside.entry(from) {
                    let out = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    out.connect(target).await.unwrap();
                    e.insert(out.clone());
                    let inside = socket.clone();
                    tokio::spawn(async move {
                        let mut buf = [0; 2000];
                        while let Ok(len) = out.recv(&mut buf).await {
                            let _ = inside.send_to(&buf[..len], from).await;
                        }
                    });
                }
                let _ = outside[&from].send(&buf[..len]).await;
            }
        });
        Self { relay: RelayAddr::new(relay.id, addr.to_string()), udp, connections }
    }
}

/// The relay's address in networks that let through only TCP or only TLS.
async fn without_udp(relay: &Relay) -> [RelayAddr; 2] {
    [Network::new(relay, Allowed::Tcp).await.relay, Network::new(relay, Allowed::Tls).await.relay]
}

/// Sends pseudo-random data and compares checksums. Returns the time it took.
async fn transfer(from: &Connection, to: &Connection, size: usize) -> Duration {
    let started = Instant::now();
    let (mut send, _) = from.open_bi().await.unwrap();
    let sending = tokio::spawn(async move {
        let (mut hash, mut left, mut n) = (Context::new(&SHA256), size, 1_u64);
        while left > 0 {
            let mut block = Vec::with_capacity(1 << 18);
            while block.len() < (1 << 18).min(left) {
                n = n.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                block.extend_from_slice(&(n >> 16).to_le_bytes());
            }
            block.truncate(left);
            left -= block.len();
            hash.update(&block);
            send.write_all(&block).await.unwrap();
        }
        send.finish().unwrap();
        hash.finish()
    });
    let (_, mut recv) = to.accept_bi().await.unwrap();
    let (mut hash, mut received, mut buf) = (Context::new(&SHA256), 0, vec![0; 1 << 18]);
    loop {
        let n = timeout(LIMIT, recv.read(&mut buf)).await.expect("stalled").unwrap();
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        received += n;
    }
    assert_eq!(received, size);
    assert_eq!(sending.await.unwrap().as_ref(), hash.finish().as_ref());
    started.elapsed()
}

#[tokio::test(flavor = "multi_thread")]
async fn data_arrives_through_the_relay() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    let [tcp, tls] = without_udp(&relay).await;
    for addr in [relay_addr(&relay), tcp, tls] {
        let (ends, [ab, ba]) = pair(&addr).await;
        for e in &ends {
            e.online().await.unwrap();
            assert!(e.addr().relays.contains(&addr));
        }
        tokio::join!(transfer(&ab, &ba, 20_000_000), transfer(&ba, &ab, 20_000_000));
        ab.send_datagram(b"hello").unwrap();
        assert_eq!(timeout(LIMIT, ba.read_datagram()).await.unwrap().unwrap(), b"hello");
    }
}

/// For example a load balancer.
#[tokio::test(flavor = "multi_thread")]
async fn other_programs_can_pass_on_connections() {
    let dir = TempDir::new();
    let more = format!("{NO_LIMIT}\n[[front]]\nlisten = '127.0.0.1:0'\n");
    let unix = if cfg!(unix) { "[[front]]\nlisten = 'unix:front.sock'" } else { "" };
    let mut relay = Relay::start(&dir, &format!("{more}{unix}"));
    let text = b"PROXY TCP4 192.0.2.7 192.0.2.1 40000 443\r\n";
    let binary = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\xc0\0\x02\x08\xc0\0\x02\x01\x9c\x40\x01\xbb";
    let ways = [
        (Allowed::Tcp, Way::Front(relay.fronts[0], text)),
        (Allowed::Tls, Way::Front(relay.fronts[0], binary)),
        #[cfg(unix)]
        (Allowed::Tcp, Way::Unix(dir.0.join("front.sock"), binary)),
    ];
    let addr = relay.fronts[0];
    for (allowed, way) in ways {
        let network = Network::with(&relay, allowed, way).await;
        let (_ends, [ab, ba]) = pair(&network.relay).await;
        tokio::join!(transfer(&ab, &ba, 5_000_000), transfer(&ba, &ab, 5_000_000));
    }

    // The limits are for the address in the header, and not for the other program.
    let mut open = Vec::new();
    for _ in 0..70 {
        open.push(Way::Front(addr, text).connect(relay.addr).await);
    }
    let count = async |open: &mut Vec<Box<dyn Pipe>>| {
        let mut n = 0;
        for s in open {
            let end = timeout(Duration::from_millis(5), s.read(&mut [0; 1])).await;
            n += usize::from(end.is_err());
        }
        n
    };
    let start = Instant::now();
    while count(&mut open).await > 64 {
        assert!(start.elapsed() < Duration::from_secs(8), "too many connections");
    }
    assert_eq!(count(&mut open).await, 64);
    let network = Network::with(&relay, Allowed::Tcp, Way::Front(addr, binary)).await;
    timeout(LIMIT, endpoint(network.relay, token()).online()).await.unwrap().unwrap();

    // Without a header, nobody knows where it is from.
    let network = Network::with(&relay, Allowed::Tcp, Way::Front(addr, b"")).await;
    let e = endpoint(network.relay, token());
    assert!(timeout(Duration::from_secs(3), e.online()).await.is_err());
    relay.stop();
    assert!(!dir.0.join("front.sock").exists());
}

/// One node uses UDP, one TCP and one WebSocket, and each reaches the others.
#[tokio::test(flavor = "multi_thread")]
async fn all_kinds_of_connections_work_together() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    let [tcp, tls] = without_udp(&relay).await;
    let ends = [relay_addr(&relay), tcp, tls].map(|addr| endpoint(addr, token()));
    for e in &ends {
        timeout(LIMIT, e.online()).await.unwrap().unwrap();
    }
    for (a, b) in [(0, 1), (1, 2), (2, 0)] {
        let ab = ends[a].connect(ends[b].node_id(), PROTOCOL);
        let ab = timeout(LIMIT, ab).await.unwrap().unwrap();
        let ba = ends[b].accept().await.unwrap();
        tokio::join!(transfer(&ab, &ba, 5_000_000), transfer(&ba, &ab, 5_000_000));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_return_to_udp() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let test = async |allowed| {
        let network = Network::new(&relay, allowed).await;
        let (_ends, [ab, ba]) = pair(&network.relay).await;
        let connections = || network.connections.load(Ordering::Relaxed);
        assert_eq!(connections(), 2);
        network.udp.store(true, Ordering::Relaxed);
        let started = Instant::now();
        // The next attempt comes soon after the start. The relay closes connections when
        // nobody has used them for 10 seconds.
        while connections() > 0 {
            assert!(started.elapsed() < LIMIT, "{} connections", connections());
            let took = transfer(&ab, &ba, 1_000_000).await;
            assert!(took < Duration::from_secs(1), "interrupted for {took:?}");
        }
    };
    tokio::join!(test(Allowed::Tcp), test(Allowed::Tls));
}

/// An HTTP proxy that asks for a password, knows the relay by a name that nobody else knows,
/// and only lets TLS through. Counts those it has let in.
async fn proxy(relay: &Relay) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, target) = (listener.local_addr().unwrap(), relay.addr);
    let users = Arc::new(AtomicUsize::new(0));
    let count = users.clone();
    tokio::spawn(async move {
        while let Ok((mut inside, _)) = listener.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(inside.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("CONNECT relay.invalid:443 HTTP/1.1\r\n"));
                // user:p@ss
                if !request.contains("\r\nProxy-Authorization: Basic dXNlcjpwQHNz\r\n") {
                    let answer = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
                    return inside.write_all(answer).await.unwrap();
                }
                inside.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                assert_eq!(inside.read_u8().await.unwrap(), 22);
                let mut outside = TcpStream::connect(target).await.unwrap();
                outside.write_u8(22).await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                let _ = copy_bidirectional(&mut inside, &mut outside).await;
            });
        }
    });
    (addr, users)
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_reach_the_relay_through_a_proxy() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    let (proxy, users) = proxy(&relay).await;
    let addr = RelayAddr::new(relay.id, "relay.invalid:443");
    let node = |login: &str| {
        let proxy: Proxy = format!("http://{login}@{proxy}").parse().unwrap();
        let builder = Endpoint::builder().protocol(PROTOCOL).relay(addr.clone(), token());
        builder.proxy(proxy).start().unwrap()
    };
    let inside = node("user:p%40ss");
    timeout(LIMIT, inside.online()).await.unwrap().unwrap();
    assert_eq!(users.load(Ordering::Relaxed), 1);
    let outside = endpoint(relay_addr(&relay), token());
    let ab = timeout(LIMIT, outside.connect(inside.node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = inside.accept().await.unwrap();
    tokio::join!(transfer(&ab, &ba, 20_000_000), transfer(&ba, &ab, 20_000_000));

    let wrong = node("user:wrong");
    assert!(timeout(Duration::from_secs(4), wrong.online()).await.is_err());
    assert_eq!(users.load(Ordering::Relaxed), 1);
}

/// One is enough otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn policies_can_choose_a_relay() {
    let dirs = [(); 2].map(|()| TempDir::new());
    let relays = [0, 1].map(|i| Relay::start(&dirs[i], NO_LIMIT));
    let node = || {
        let builder = Endpoint::builder().protocol(PROTOCOL).relay_only();
        let builder = relays.iter().fold(builder, |b, r| b.relay(relay_addr(r), token()));
        builder.start().unwrap()
    };
    let ends = [node(), node()];
    let ab = timeout(LIMIT, ends[0].connect(ends[1].node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = ends[1].accept().await.unwrap();
    // Packets through each relay while something is sent.
    let sent = async || {
        let count = || {
            let paths = ab.paths();
            relays.each_ref().map(|r| {
                let through = paths.iter().filter(|p| p.route == Route::Relay(r.id));
                through.map(|p| p.sent_packets).sum::<u64>()
            })
        };
        let (mut last, mut sum) = (count(), [0; 2]);
        let mut transfer = pin!(transfer(&ab, &ba, 3_000_000));
        let mut is_done = false;
        while !is_done {
            is_done = timeout(Duration::from_millis(2), &mut transfer).await.is_ok();
            for (now, (last, sum)) in count().into_iter().zip(last.iter_mut().zip(&mut sum)) {
                // On busy computers a path may be gone for a while, or be replaced by a new one
                // that counts from zero.
                if now > 0 {
                    *sum += now.checked_sub(*last).unwrap_or(now);
                    *last = now;
                }
            }
        }
        sum
    };
    for i in [0, 1, 0] {
        let line = Line::through(relays[i].id);
        // Busy computers let it look as if a relay had failed, and then the other one helps.
        let tier = Tier::fastest(["chosen"]).or_wait();
        let policy = Policy::new().line("chosen", line).tiers([tier]);
        ends[0].set_policy(&policy).unwrap();
        let started = Instant::now();
        while ab.traffic()[0].lines_fail {
            assert!(started.elapsed() < LIMIT);
            sleep(Duration::from_millis(5)).await;
        }
        let sent = sent().await;
        assert!(sent[i] > 2000 && sent[1 - i] < 200, "{sent:?} {i}");
    }
}

// Relays that exchange packets

/// Settings for one that waits for the other, and one that connects to it at this address.
fn waiting(dirs: &[TempDir; 2], more: &str) -> String {
    format!("{NO_LIMIT}\n[[peer]]\nname = 'second'\nid = '{}'\n{more}", Relay::id_in(&dirs[1]))
}

fn connecting(to: &RelayAddr, more: &str) -> String {
    let (id, addr) = (to.node, &to.hosts[0]);
    format!("{NO_LIMIT}\n[[peer]]\nname = 'first'\naddress = '{id}@{addr}'\n{more}")
}

/// Each node only knows its own relay and the ID of the other node.
async fn at_different_relays(relays: [&Relay; 2]) -> ([Endpoint; 2], [Connection; 2]) {
    let ends = relays.map(|r| endpoint(relay_addr(r), token()));
    let ab = timeout(LIMIT, ends[0].connect(ends[1].node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = ends[1].accept().await.unwrap();
    for (connection, relay) in [&ab, &ba].into_iter().zip(relays) {
        assert_eq!(connection.route(), Route::Relay(relay.id));
        assert!(connection.paths()[0].through_several_relays);
    }
    (ends, [ab, ba])
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_at_different_relays_reach_each_other() {
    let dirs = [(); 2].map(|()| TempDir::new());
    let first = Relay::start(&dirs[0], &waiting(&dirs, "access = true"));
    let [tcp, tls] = without_udp(&first).await;
    for between in [relay_addr(&first), tcp, tls] {
        let second = Relay::start(&dirs[1], &connecting(&between, "access = true"));
        let (_ends, [ab, ba]) = at_different_relays([&first, &second]).await;
        tokio::join!(transfer(&ab, &ba, 20_000_000), transfer(&ba, &ab, 20_000_000));
        // Packets of the full size fit, too.
        let hello = vec![7; MAX_DATAGRAM];
        ab.send_datagram(&hello).unwrap();
        assert_eq!(timeout(LIMIT, ba.read_datagram()).await.unwrap().unwrap(), hello);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_survive_restarts_of_relays_that_are_connected() {
    let dirs = [(); 2].map(|()| TempDir::new());
    let first = Relay::start(&dirs[0], &waiting(&dirs, "access = true"));
    let second = connecting(&relay_addr(&first), "access = true");
    let settings = [waiting(&dirs, "access = true"), second];
    let mut relays = [first, Relay::start(&dirs[1], &settings[1])];
    let (_ends, [ab, ba]) = at_different_relays(relays.each_ref()).await;
    for i in [0, 1] {
        let (ab, ba) = (ab.clone(), ba.clone());
        let transferring = tokio::spawn(async move { transfer(&ab, &ba, 60_000_000).await });
        sleep(Duration::from_millis(100)).await;
        // Stopping takes a while on a busy computer.
        assert!(!transferring.is_finished());
        relays[i].stop();
        sleep(Duration::from_millis(500)).await;
        relays[i] = Relay::start_at(&dirs[i], relays[i].addr, &settings[i]);
        timeout(LIMIT, transferring).await.unwrap().unwrap();
    }
}

/// Four relays in a square, and a controller that has no nodes.
#[tokio::test(flavor = "multi_thread")]
async fn a_mesh_connects_nodes_at_relays_that_are_not_connected() {
    let dirs = [(); 5].map(|()| TempDir::new());
    let ids = dirs.each_ref().map(Relay::id_in);
    let addrs = [(); 5].map(|()| free_port());
    let of = |i: usize| format!("{}@{}", ids[i], addrs[i]);
    let relay = |i| format!("[[controller.relay]]\nname = 'r{i}'\naddress = '{}'\n", of(i));
    let link = |(a, b)| format!("[[controller.link]]\nbetween = ['r{a}', 'r{b}']\n");
    let links = [(0, 1), (1, 2), (2, 3), (3, 0)].map(link).concat();
    let controller = format!("[controller]\n{}{links}", (0..4).map(relay).collect::<String>());
    let member = format!("{NO_LIMIT}\n[mesh]\ncontroller = '{}'\naccess = true", of(4));
    let start = |i: usize| {
        let more = if i == 4 { &controller } else { &member };
        Relay::start_at(&dirs[i], addrs[i], more)
    };
    let mut relays = [0, 1, 2, 3, 4].map(start);
    let (_ends, [ab, ba]) = at_different_relays([&relays[0], &relays[2]]).await;
    tokio::join!(transfer(&ab, &ba, 20_000_000), transfer(&ba, &ab, 20_000_000));
    let hello = vec![7; MAX_DATAGRAM];
    ab.send_datagram(&hello).unwrap();
    assert_eq!(timeout(LIMIT, ba.read_datagram()).await.unwrap().unwrap(), hello);

    // Each of the two in between can fail, even while the controller is away.
    relays[4].stop();
    for i in [1, 3] {
        let (ab, ba) = (ab.clone(), ba.clone());
        let transferring = tokio::spawn(async move { transfer(&ab, &ba, 60_000_000).await });
        sleep(Duration::from_millis(100)).await;
        // Stopping takes a while on a busy computer.
        assert!(!transferring.is_finished());
        relays[i].stop();
        timeout(LIMIT, transferring).await.unwrap().unwrap();
        relays[i] = start(i);
        // Until the others are connected with it again, which they try from time to time.
        sleep(Duration::from_secs(5)).await;
    }
}

/// Members of a network that both relays share, one that only the first allows them to share,
/// and nodes with a token.
#[tokio::test(flavor = "multi_thread")]
async fn only_shared_networks_reach_the_other_relay() {
    let networks = [(); 2].map(|()| NetworkKey::generate().unwrap());
    let ids = networks.each_ref().map(|n| n.id().to_string());
    let dirs = [(); 2].map(|()| TempDir::new());
    let known = ids.each_ref().map(|id| format!("[[network]]\nid = '{id}'\n")).concat();
    let both = format!("access = true\nnetworks = ['{}', '{}']\n{known}", ids[0], ids[1]);
    let first = Relay::start(&dirs[0], &waiting(&dirs, &both));
    let one = format!("networks = ['{}']\n{known}", ids[0]);
    let second = Relay::start(&dirs[1], &connecting(&relay_addr(&first), &one));
    let node = |relay: &Relay, network: Option<&NetworkKey>| {
        let key = SecretKey::generate().unwrap();
        let access = network.map_or_else(token, |n| certificate(n, &key));
        let b = Endpoint::builder().protocol(PROTOCOL).relay(relay_addr(relay), access);
        b.key(key).relay_only().start().unwrap()
    };
    let shared = [&first, &second].map(|r| node(r, Some(&networks[0])));
    let there = shared[0].connect(shared[1].node_id(), PROTOCOL);
    let there = timeout(LIMIT, there).await.unwrap().unwrap();
    let back = shared[1].accept().await.unwrap();
    transfer(&there, &back, 1_000_000).await;
    let fails = async |network| {
        let ends = [&first, &second].map(|r| node(r, network));
        ends[1].online().await.unwrap();
        let hidden = ends[0].connect(ends[1].node_id(), PROTOCOL);
        assert!(timeout(Duration::from_secs(3), hidden).await.is_err());
    };
    tokio::join!(fails(Some(&networks[1])), fails(None));
}

/// Without a certificate at first.
#[tokio::test(flavor = "multi_thread")]
async fn invited_nodes_get_into_a_network() {
    let network = NetworkKey::generate().unwrap();
    let dir = TempDir::new();
    let listen = free_port();
    let settings = format!("[[network]]\nid = '{}'", network.id());
    let mut relay = Relay::start_at(&dir, listen, &settings);
    let addr = relay_addr(&relay);
    let member = || {
        let key = SecretKey::generate().unwrap();
        let b =
            Endpoint::builder().protocol(PROTOCOL).relay(addr.clone(), certificate(&network, &key));
        b.key(key).relay_only().start().unwrap()
    };
    let (admin, other) = (member(), member());
    let pass = InviteSecret::generate().unwrap().pass();
    let end = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 600;
    let invitation = network.invite(&Invitation::new(&pass, admin.node_id(), end)).unwrap();
    let list = network.revoke(&RevocationList::new(3, Default::default())).unwrap();
    let notices = vec![Notice::RevocationList(list), Notice::Invitation(invitation.clone())];
    admin.set_notices(&addr.node, notices).unwrap();
    timeout(LIMIT, admin.notices_accepted(&addr.node)).await.unwrap().unwrap();
    // One that the relay does not accept.
    let foreign = NetworkKey::generate().unwrap();
    let foreign = foreign.invite(&Invitation::new(&pass, admin.node_id(), end)).unwrap();
    other.set_notices(&addr.node, vec![Notice::Invitation(foreign)]).unwrap();
    let answer = timeout(LIMIT, other.notices_accepted(&addr.node)).await.unwrap();
    assert_eq!(answer, Err(Refusal::NotAllowed));

    // The relay forgets the invitation, but is told again.
    relay.stop();
    let relay = Relay::start_at(&dir, listen, &settings);

    let key = SecretKey::generate().unwrap();
    let access = certificate(&network, &key);
    let new = Endpoint::builder().protocol(PROTOCOL).key(key).relay_only().start().unwrap();
    let to = |node: &Endpoint| NodeAddr::new(node.node_id());
    assert_eq!(new.connect(to(&admin), PROTOCOL).await.err(), Some(ConnectError::NoAddress));
    new.set_relay(addr.clone(), vec![Access::Invited(pass)]).unwrap();
    let connect = async {
        loop {
            match new.connect(to(&admin), PROTOCOL).await {
                Ok(c) => return c,
                // The other node has not noticed yet that the relay has restarted.
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    };
    let there = timeout(LIMIT, connect).await.unwrap();
    let back = admin.accept().await.unwrap();
    transfer(&there, &back, 100_000).await;
    let hidden = new.connect(to(&other), PROTOCOL);
    assert!(timeout(Duration::from_secs(2), hidden).await.is_err());

    // The connection continues, and others are reachable now.
    new.set_relay(addr.clone(), vec![access]).unwrap();
    let to_other = timeout(LIMIT, new.connect(to(&other), PROTOCOL)).await.unwrap().unwrap();
    transfer(&to_other, &other.accept().await.unwrap(), 100_000).await;
    transfer(&there, &back, 100_000).await;

    assert!(new.remove_relay(&relay.id) && !new.remove_relay(&relay.id));
    assert!(new.set_notices(&relay.id, Vec::new()).is_err());
}

/// The address of the other node names a relay that does not let this one in.
#[tokio::test(flavor = "multi_thread")]
async fn the_own_relay_helps_to_reach_nodes_at_others() {
    let networks = [(); 2].map(|()| NetworkKey::generate().unwrap());
    let id = networks[0].id();
    let share = format!("networks = ['{id}']\n[[network]]\nid = '{id}'\n");
    let dirs = [(); 2].map(|()| TempDir::new());
    let first = Relay::start(&dirs[0], &waiting(&dirs, &share));
    let second = Relay::start(&dirs[1], &connecting(&relay_addr(&first), &share));
    let node = |relay: &Relay| {
        let key = SecretKey::generate().unwrap();
        let access = certificate(&networks[0], &key);
        let b = Endpoint::builder().protocol(PROTOCOL).relay(relay_addr(relay), access);
        b.key(key).relay_only().start().unwrap()
    };
    // Until the relays are connected, the own one would say that the node is not there. With
    // nothing but an ID, nodes keep asking.
    let (c, d) = (node(&first), node(&second));
    timeout(LIMIT, c.connect(d.node_id(), PROTOCOL)).await.unwrap().unwrap();
    let (a, b) = (node(&first), node(&second));
    timeout(LIMIT, b.online()).await.unwrap().unwrap();
    let ab = timeout(LIMIT, a.connect(b.addr(), PROTOCOL)).await.unwrap().unwrap();
    let ba = b.accept().await.unwrap();
    transfer(&ab, &ba, 1_000_000).await;
    assert!(
        ab.paths().iter().any(|p| p.route == Route::Relay(first.id) && p.through_several_relays)
    );
}

/// Run with `cargo test --release -- --ignored --nocapture large`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes long"]
async fn large_files_arrive() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    let [tcp, tls] = without_udp(&relay).await;
    for (name, addr) in [("UDP", relay_addr(&relay)), ("TCP", tcp), ("WebSocket", tls)] {
        let (_ends, [ab, ba]) = pair(&addr).await;
        let took = transfer(&ab, &ba, 1 << 30).await;
        let rate = 8.0 * 1.074 / took.as_secs_f64();
        println!("{name}: 1 GiB in {took:?}, {rate:.2} Gbit/s, {:?}", ab.stats());
    }
}

/// With the default limit of 100 Mbit/s for each node.
#[tokio::test(flavor = "multi_thread")]
async fn the_limit_of_the_relay_is_used_well() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let (_ends, [ab, ba]) = pair(&relay_addr(&relay)).await;
    let took = transfer(&ab, &ba, 25_000_000).await;
    let rate = 200.0 / took.as_secs_f64();
    assert!((50.0..130.0).contains(&rate), "{rate} Mbit/s {:?}", ab.stats());
    assert_eq!(ab.paths()[0].max_mbit, Some(100.0));
}

/// Packets that the relay dropped because a node has sent too much.
async fn over_limit(relay: &Relay) -> u64 {
    let mut stream = TcpStream::connect(relay.metrics.unwrap()).await.unwrap();
    stream.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await.unwrap();
    let mut page = String::new();
    stream.read_to_string(&mut page).await.unwrap();
    let name = "plymesh_relay_over_limit_packets_total{group=\"access\",limit=\"node\"} ";
    page.lines().find_map(|l| l.strip_prefix(name)).unwrap().parse().unwrap()
}

/// The node sends no faster, so nothing has to be repeated.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_keep_to_the_limit_of_their_token() {
    const GUESTS: &str = "a token for guests";
    let dir = TempDir::new();
    let guests = format!("{{ token = '{GUESTS}', rate_mbit = 8 }}");
    let relay = Relay::start_with_tokens(&dir, &guests, "[metrics]\nlisten = '127.0.0.1:0'");
    let addr = relay_addr(&relay);
    let guest = endpoint(addr.clone(), Access::Token(GUESTS.into()));
    let other = endpoint(addr, token());
    let ab = timeout(LIMIT, guest.connect(other.node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = other.accept().await.unwrap();
    assert_eq!((ab.paths()[0].max_mbit, ba.paths()[0].max_mbit), (Some(8.0), Some(100.0)));
    let took = transfer(&ab, &ba, 5_000_000).await;
    let rate = 40.0 / took.as_secs_f64();
    // Slower only if the computer is busy.
    assert!((4.0..8.4).contains(&rate), "{rate} Mbit/s");
    // What the node believes to be lost may only be late on a busy computer.
    assert_eq!(over_limit(&relay).await, 0, "{:?}", ab.stats());
    // The other direction has another limit.
    let took = transfer(&ba, &ab, 5_000_000).await;
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_survive_a_restart_of_the_relay() {
    let dir = TempDir::new();
    let mut relay = Relay::start(&dir, "");
    let [tcp, tls] = without_udp(&relay).await;
    for addr in [relay_addr(&relay), tcp, tls] {
        let (_ends, [ab, ba]) = pair(&addr).await;
        let transferring = tokio::spawn(async move {
            transfer(&ab, &ba, 50_000_000).await;
            (ab, ba)
        });
        sleep(Duration::from_millis(300)).await;
        let listen = relay.addr;
        // Stopping takes a while on a busy computer.
        assert!(!transferring.is_finished());
        tokio::task::spawn_blocking(move || relay.stop()).await.unwrap();
        sleep(Duration::from_millis(500)).await;
        relay = Relay::start_at(&dir, listen, "");
        timeout(LIMIT, transferring).await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_are_refused() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, "");
    let refused = ConnectError::RelayRefused(Refusal::NotAllowed);
    for access in [Access::Listed, Access::Token("wrong".into())] {
        let e = endpoint(relay_addr(&relay), access);
        assert_eq!(timeout(LIMIT, e.online()).await.unwrap(), Err(refused));
        assert!(e.addr().relays.is_empty());
        let refused = RelayState::Refused(Refusal::NotAllowed);
        assert_eq!(e.relays(), [(relay_addr(&relay), refused)]);
    }
    let member = endpoint(relay_addr(&relay), token());
    member.online().await.unwrap();
    assert_eq!(member.relays(), [(relay_addr(&relay), RelayState::Connected)]);
    // This one has no relay of its own, and the member's does not know it.
    let other = Endpoint::builder().start().unwrap();
    let result = timeout(LIMIT, other.connect(member.addr(), PROTOCOL)).await.unwrap();
    assert_eq!(result.err(), Some(refused));
}

fn certificate(network: &NetworkKey, key: &SecretKey) -> Access {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let member = Member::new(key.node_id(), 1, now - 60, now + 3600);
    Access::Certificate(network.admit(&member).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn members_find_each_other_but_not_other_networks() {
    let networks = [(); 2].map(|()| NetworkKey::generate().unwrap());
    let ids = networks.each_ref().map(|n| format!("[[network]]\nid = '{}'\n", n.id()));
    let dir = TempDir::new();
    let relay = Relay::start(&dir, &ids.concat());
    let node = |member_of: &[usize]| {
        let key = SecretKey::generate().unwrap();
        let mut b = Endpoint::builder().protocol(PROTOCOL);
        for n in member_of {
            b = b.relay(relay_addr(&relay), certificate(&networks[*n], &key));
        }
        b.key(key).start().unwrap()
    };
    let [first, second, both] = [node(&[0]), node(&[1]), node(&[0, 1])];
    for e in [&first, &second, &both] {
        timeout(LIMIT, e.online()).await.unwrap().unwrap();
    }
    for e in [&first, &second] {
        let there = timeout(LIMIT, e.connect(both.node_id(), PROTOCOL)).await.unwrap().unwrap();
        let back = both.accept().await.unwrap();
        transfer(&there, &back, 10_000).await;
    }
    let hidden = first.connect(second.node_id(), PROTOCOL);
    assert!(timeout(Duration::from_secs(3), hidden).await.is_err());
}

/// The nodes only know each other's ID and find a direct path with the help of the relay.
#[tokio::test(flavor = "multi_thread")]
async fn direct_paths_are_found() {
    let dir = TempDir::new();
    let mut relay = Relay::start(&dir, NO_LIMIT);
    let ends = [(); 2].map(|()| {
        let builder = Endpoint::builder().protocol(PROTOCOL).relay(relay_addr(&relay), token());
        builder.start().unwrap()
    });
    let ab = timeout(LIMIT, ends[0].connect(ends[1].node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = ends[1].accept().await.unwrap();
    let direct = async {
        while [&ab, &ba].iter().any(|c| !matches!(c.route(), Route::Direct(_))) {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(5), direct).await.unwrap();
    // The relay is no longer needed.
    tokio::task::spawn_blocking(move || relay.stop()).await.unwrap();
    transfer(&ab, &ba, 20_000_000).await;
    transfer(&ba, &ab, 20_000_000).await;
}

/// Directly and through the relay, so that it does not matter if the relay fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_little_data_takes_two_ways() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    let node = || {
        let builder = Endpoint::builder().protocol(PROTOCOL);
        builder.relay(relay_addr(&relay), token()).start().unwrap()
    };
    let ends = [node(), node()];
    let ab = timeout(LIMIT, ends[0].connect(ends[1].node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = ends[1].accept().await.unwrap();
    // Computers with several network interfaces do not need the relay for this.
    let policy = Policy::new().tiers([Tier::duplicate(["direct", "relay"])]);
    ab.set_policy(Some(&policy)).unwrap();
    let started = Instant::now();
    let is_protected = || ab.traffic()[0].protection == Some(Protection::Relay);
    while !matches!(ab.route(), Route::Direct(_)) || !is_protected() {
        assert!(started.elapsed() < LIMIT, "{:?}", ab.paths());
        sleep(Duration::from_millis(20)).await;
    }
    let sent = || {
        let paths = ab.paths();
        let relayed = paths.iter().find(|p| matches!(p.route, Route::Relay(_)));
        relayed.map_or(0, |p| p.sent_packets)
    };
    let before = sent();
    let mut relay = Some(relay);
    let mut stopping = None;
    let mut arrived = Vec::new();
    for i in 0..200_u32 {
        ab.send_datagram(&i.to_be_bytes()).unwrap();
        if i == 100 {
            assert!(sent() - before > 80, "{}", sent() - before);
            let mut relay = relay.take().unwrap();
            stopping = Some(tokio::task::spawn_blocking(move || relay.stop()));
        }
        while let Ok(d) = timeout(Duration::from_millis(5), ba.read_datagram()).await {
            arrived.push(u32::from_be_bytes(d.unwrap().try_into().unwrap()));
        }
    }
    stopping.unwrap().await.unwrap();
    // Nothing is sent again, but the last ones may take longer on a busy computer.
    while arrived.len() < 200
        && let Ok(d) = timeout(Duration::from_secs(2), ba.read_datagram()).await
    {
        arrived.push(u32::from_be_bytes(d.unwrap().try_into().unwrap()));
    }
    arrived.sort_unstable();
    assert_eq!(arrived, Vec::from_iter(0..200));
}

/// Nodes that cannot reach each other directly use two relays.
#[tokio::test(flavor = "multi_thread")]
async fn one_of_two_relays_can_stop() {
    let dirs = [(); 2].map(|()| TempDir::new());
    let mut relays = [0, 1].map(|i| Some(Relay::start(&dirs[i], NO_LIMIT)));
    let node = || {
        let builder = Endpoint::builder().protocol(PROTOCOL).relay_only();
        let add = |b: plymesh::Builder, r: &Relay| b.relay(relay_addr(r), token());
        relays.iter().flatten().fold(builder, add).start().unwrap()
    };
    let ends = [node(), node()];
    let ab = timeout(LIMIT, ends[0].connect(ends[1].node_id(), PROTOCOL)).await.unwrap().unwrap();
    let ba = ends[1].accept().await.unwrap();
    let started = Instant::now();
    let is_through = |r: &Relay| ab.paths().iter().any(|p| p.route == Route::Relay(r.id));
    while !relays.iter().flatten().all(is_through) {
        assert!(started.elapsed() < LIMIT, "{:?}", ab.paths());
        sleep(Duration::from_millis(20)).await;
    }
    // Computers with several network interfaces would not need both.
    let lines = relays.each_ref().map(|r| Line::through(r.as_ref().unwrap().id));
    let [first, second] = lines;
    let policy = Policy::new().line("1", first).line("2", second);
    ab.set_policy(Some(&policy.tiers([Tier::duplicate(["1", "2"])]))).unwrap();
    let mut stopping = None;
    let mut arrived = Vec::new();
    for i in 0..200_u32 {
        ab.send_datagram(&i.to_be_bytes()).unwrap();
        if i == 100 {
            let mut relay = relays[0].take().unwrap();
            stopping = Some(tokio::task::spawn_blocking(move || relay.stop()));
        }
        while let Ok(d) = timeout(Duration::from_millis(5), ba.read_datagram()).await {
            arrived.push(u32::from_be_bytes(d.unwrap().try_into().unwrap()));
        }
    }
    stopping.unwrap().await.unwrap();
    // Nothing is sent again, but the last ones may take longer on a busy computer.
    while arrived.len() < 200
        && let Ok(d) = timeout(Duration::from_secs(2), ba.read_datagram()).await
    {
        arrived.push(u32::from_be_bytes(d.unwrap().try_into().unwrap()));
    }
    arrived.sort_unstable();
    assert_eq!(arrived, Vec::from_iter(0..200));
    transfer(&ab, &ba, 3_000_000).await;
    transfer(&ba, &ab, 3_000_000).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_reader_does_not_affect_others() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    let (_ends, [ab, ba]) = pair(&relay_addr(&relay)).await;
    let (mut blocked, _keep) = ab.open_bi().await.unwrap();
    let mut written = 0;
    while let Ok(n) = timeout(Duration::from_millis(500), blocked.write(&[0; 65_536])).await {
        written += n.unwrap();
    }
    assert!(written < 5_000_000, "{written} bytes are in memory");
    let (_send, recv) = ba.accept_bi().await.unwrap();
    transfer(&ab, &ba, 10_000_000).await;
    drop(recv);
    let e = loop {
        match blocked.write(&[0; 65_536]).await {
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    let e = e.get_ref().unwrap().downcast_ref::<StreamError>().copied();
    assert_eq!(e, Some(StreamError::Stopped(0)));
}
