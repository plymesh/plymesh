//! Nodes that use the relay through the library.

mod common;
#[path = "common/server.rs"]
mod server;

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA256};
use common::TOKEN;
use plymesh::proto::membership::{Member, NetworkKey};
use plymesh::{
    Access, ConnectError, Connection, Endpoint, Refusal, RelayAddr, Route, SecretKey, StreamError,
};
use server::{Relay, TempDir};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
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

/// A network that lets only TCP through. Returns the relay's address in it.
async fn only_tcp(relay: &Relay) -> RelayAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, target): (SocketAddr, _) = (listener.local_addr().unwrap(), relay.addr);
    tokio::spawn(async move {
        while let Ok((mut inside, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut outside = TcpStream::connect(target).await.unwrap();
                let _ = copy_bidirectional(&mut inside, &mut outside).await;
            });
        }
    });
    RelayAddr::new(relay.id, addr.to_string())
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
    for addr in [relay_addr(&relay), only_tcp(&relay).await] {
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

/// Run with `cargo test --release -- --ignored --nocapture large`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes long"]
async fn large_files_arrive() {
    let dir = TempDir::new();
    let relay = Relay::start(&dir, NO_LIMIT);
    for (name, addr) in [("UDP", relay_addr(&relay)), ("TCP", only_tcp(&relay).await)] {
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
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_survive_a_restart_of_the_relay() {
    let dir = TempDir::new();
    let mut relay = Relay::start(&dir, "");
    for addr in [relay_addr(&relay), only_tcp(&relay).await] {
        let (_ends, [ab, ba]) = pair(&addr).await;
        let transferring = tokio::spawn(async move {
            transfer(&ab, &ba, 30_000_000).await;
            (ab, ba)
        });
        sleep(Duration::from_millis(700)).await;
        let listen = relay.addr;
        tokio::task::spawn_blocking(move || relay.stop()).await.unwrap();
        assert!(!transferring.is_finished());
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
    }
    let member = endpoint(relay_addr(&relay), token());
    member.online().await.unwrap();
    // This one has no relay of its own, and the member's does not know it.
    let other = Endpoint::builder().start().unwrap();
    let result = timeout(LIMIT, other.connect(member.addr(), PROTOCOL)).await.unwrap();
    assert_eq!(result.err(), Some(refused));
}

fn certificate(network: &NetworkKey, key: &SecretKey) -> Access {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let member = Member {
        node: key.node_id(),
        serial: 1,
        not_before: now - 60,
        not_after: now + 3600,
        addresses: vec![],
        subnets: vec![],
    };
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
