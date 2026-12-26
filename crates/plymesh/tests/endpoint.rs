//! Endpoints on real sockets, without a relay.

use std::sync::Arc;
use std::time::Duration;

use plymesh::{
    ConnectError, Connection, ConnectionError, DatagramError, Endpoint, Lookup, LookupFuture,
    MAX_DATAGRAM, NodeAddr, NodeId, Route, SecretKey, SendStream, StreamError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::time::{sleep, timeout};

const PROTOCOL: &[u8] = b"test/1";
const LIMIT: Duration = Duration::from_secs(20);

fn endpoint() -> Endpoint {
    let local = "127.0.0.1:0".parse().unwrap();
    Endpoint::builder().protocol(PROTOCOL).bind(local).start().unwrap()
}

async fn pair() -> ([Endpoint; 2], [Connection; 2]) {
    let (a, b) = (endpoint(), endpoint());
    let ab = a.connect(b.addr(), PROTOCOL).await.unwrap();
    let ba = b.accept().await.unwrap();
    ([a, b], [ab, ba])
}

fn stream_error(e: std::io::Error) -> StreamError {
    *e.get_ref().unwrap().downcast_ref().unwrap()
}

/// Writes until the peer no longer wants it.
async fn write_until_stopped(send: &mut SendStream) -> StreamError {
    loop {
        match send.write(&[0; 1000]).await {
            Ok(_) => sleep(Duration::from_millis(1)).await,
            Err(e) => return stream_error(e),
        }
    }
}

#[tokio::test]
async fn data_arrives() {
    let ([a, b], [ab, ba]) = pair().await;
    assert_eq!((ab.peer(), ba.peer()), (b.node_id(), a.node_id()));
    assert_eq!((ab.protocol(), ba.protocol()), (PROTOCOL, PROTOCOL));
    assert_eq!(ab.route(), Route::Direct(b.local_addrs()[0]));

    let other = ba.clone();
    // Sends back everything.
    let echo = tokio::spawn(async move {
        let (mut send, mut recv) = ba.accept_bi().await.unwrap();
        copy(&mut recv, &mut send).await.unwrap();
        send.shutdown().await.unwrap();
        ba
    });
    let (mut send, mut recv) = ab.open_bi().await.unwrap();
    let data: Vec<u8> = (0..20_000_000_u32).map(|i| (i ^ i >> 8) as u8).collect();
    let expected = data.clone();
    let writing = tokio::spawn(async move {
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        send.delivered().await.unwrap();
        send
    });
    let mut received = Vec::new();
    let result = timeout(LIMIT, recv.read_to_end(&mut received)).await;
    let all = (received.len(), ab.stats(), other.stats());
    result.unwrap_or_else(|_| panic!("only this has arrived: {all:?}")).unwrap();
    assert!(received == expected);
    assert_eq!(recv.read(&mut [0; 10]).await.unwrap(), 0, "the end stays the end");
    let mut send = writing.await.unwrap();
    assert_eq!(send.finish(), Err(StreamError::Finished));
    let e = send.write(b"more").await.unwrap_err();
    assert_eq!(stream_error(e), StreamError::Finished);
    assert!(ab.stats().sent_bytes > 20_000_000);
    echo.await.unwrap();
}

#[tokio::test]
async fn datagrams_arrive() {
    let (_endpoints, [ab, ba]) = pair().await;
    for size in [0, 1, MAX_DATAGRAM] {
        ab.send_datagram(&vec![7; size]).unwrap();
        assert_eq!(ba.read_datagram().await.unwrap(), vec![7; size]);
    }
    let too_large = ab.send_datagram(&[0; MAX_DATAGRAM + 1]);
    assert_eq!(too_large, Err(DatagramError::TooLarge));
}

#[tokio::test]
async fn both_sides_can_open_many_streams() {
    let (_endpoints, connections) = pair().await;
    let tasks = connections.map(|c| {
        tokio::spawn(async move {
            let accepting = c.clone();
            let answering = tokio::spawn(async move {
                for _ in 0..1000 {
                    let (mut send, mut recv) = accepting.accept_bi().await.unwrap();
                    tokio::spawn(async move {
                        let n = recv.read_u32().await.unwrap();
                        send.write_u32(n + 1).await.unwrap();
                        send.finish().unwrap();
                    });
                }
            });
            let mut asking = Vec::new();
            for i in 0..1000 {
                // Waits, because fewer streams are allowed at the same time.
                let (mut send, mut recv) = c.open_bi().await.unwrap();
                asking.push(tokio::spawn(async move {
                    send.write_u32(i).await.unwrap();
                    send.finish().unwrap();
                    assert_eq!(recv.read_u32().await.unwrap(), i + 1);
                }));
            }
            for t in asking {
                t.await.unwrap();
            }
            answering.await.unwrap();
            c
        })
    });
    for t in tasks {
        timeout(LIMIT, t).await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn streams_can_be_given_up() {
    let (_endpoints, [ab, ba]) = pair().await;
    let (mut send, mut recv) = ab.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    let (mut answer, mut question) = ba.accept_bi().await.unwrap();
    question.read_exact(&mut [0; 5]).await.unwrap();
    send.reset(5);
    let e = question.read(&mut [0; 5]).await.unwrap_err();
    assert_eq!(stream_error(e), StreamError::Reset(5));
    recv.stop(6);
    assert_eq!(write_until_stopped(&mut answer).await, StreamError::Stopped(6));

    // Even if everything was written before.
    let (mut send, _) = ab.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    let (_, mut question) = ba.accept_bi().await.unwrap();
    send.write_all(&[0; 4_000_000]).await.unwrap();
    question.stop(7);
    let _ = send.finish();
    sleep(Duration::from_millis(100)).await;
    let result = send.finish().and(send.delivered().await);
    assert_eq!(result, Err(StreamError::Stopped(7)));

    // The same happens when they are dropped.
    let (mut send, recv) = ab.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    let (mut answer, mut question) = ba.accept_bi().await.unwrap();
    question.read_exact(&mut [0; 5]).await.unwrap();
    drop((send, recv));
    let e = question.read(&mut [0; 5]).await.unwrap_err();
    assert_eq!(stream_error(e), StreamError::Reset(0));
    assert_eq!(write_until_stopped(&mut answer).await, StreamError::Stopped(0));
}

#[tokio::test]
async fn closing_is_noticed() {
    let ([a, b], [ab, ba]) = pair().await;
    let (_send, mut recv) = ab.open_bi().await.unwrap();
    let waiting = tokio::spawn(async move { recv.read(&mut [0; 1]).await });
    ba.close(3);
    assert_eq!(ab.closed().await, ConnectionError::ClosedByPeer(3));
    let e = stream_error(waiting.await.unwrap().unwrap_err());
    assert_eq!(e, StreamError::Connection(ConnectionError::ClosedByPeer(3)));
    assert_eq!(ba.closed().await, ConnectionError::Closed);
    assert!(ab.open_bi().await.is_err() && ab.accept_bi().await.is_err());
    // A new connection is possible, and codes for other purposes are not.
    let ba = b.connect(a.addr(), PROTOCOL).await.unwrap();
    let ab = a.accept().await.unwrap();
    ba.close(0xff01);
    assert_eq!(ab.closed().await, ConnectionError::ClosedByPeer(0xfeff));
}

#[tokio::test]
async fn dropping_everything_still_delivers() {
    let ([a, _b], [ab, ba]) = pair().await;
    let (mut send, _) = ab.open_bi().await.unwrap();
    send.write_all(&[1; 3_000_000]).await.unwrap();
    send.finish().unwrap();
    drop((send, ab, a));
    let (_, mut recv) = ba.accept_bi().await.unwrap();
    let mut data = Vec::new();
    timeout(LIMIT, recv.read_to_end(&mut data)).await.unwrap().unwrap();
    assert_eq!(data.len(), 3_000_000);
    assert_eq!(ba.closed().await, ConnectionError::ClosedByPeer(0));
}

#[tokio::test]
async fn closing_an_endpoint_ends_everything() {
    let ([a, b], [ab, ba]) = pair().await;
    let accepting = tokio::spawn({
        let a = a.clone();
        async move { a.accept().await.is_none() }
    });
    let connecting = tokio::spawn({
        let a = a.clone();
        let nobody = NodeAddr::new(SecretKey::generate().unwrap().node_id());
        let nobody = nobody.with_direct("127.0.0.1:9".parse().unwrap());
        async move { a.connect(nobody, PROTOCOL).await.err() }
    });
    sleep(Duration::from_millis(50)).await;
    timeout(Duration::from_secs(2), a.close()).await.unwrap();
    assert!(accepting.await.unwrap());
    assert_eq!(connecting.await.unwrap(), Some(ConnectError::Closed));
    assert_eq!(ab.closed().await, ConnectionError::Closed);
    assert_eq!(ba.closed().await, ConnectionError::ClosedByPeer(0));
    assert_eq!(a.connect(b.addr(), PROTOCOL).await.err(), Some(ConnectError::Closed));
    assert!(a.accept().await.is_none());
    // Again, which has no effect.
    a.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ports_are_free_after_the_end() {
    let any = "127.0.0.1:0".parse().unwrap();
    for _ in 0..100 {
        // Others may take the port in the meantime, but hardly on this address.
        let tcp = std::net::TcpListener::bind(any).unwrap().local_addr().unwrap();
        let a = Endpoint::builder().protocol(PROTOCOL).bind(any).listen_tcp(tcp).start().unwrap();
        let udp = a.local_addrs()[0];
        a.close().await;
        std::net::UdpSocket::bind(udp).unwrap();
        // Windows would allow this in any case.
        #[cfg(unix)]
        std::net::TcpListener::bind(tcp).unwrap();
    }
}

#[test]
fn a_runtime_that_ends_does_not_leave_anyone_waiting() {
    let first = tokio::runtime::Runtime::new().unwrap();
    let second = tokio::runtime::Runtime::new().unwrap();
    let ([a, _b], [ab, _ba]) = first.block_on(pair());
    let waiting = second.spawn(async move { ab.closed().await });
    drop(first);
    assert_eq!(second.block_on(waiting).unwrap(), ConnectionError::Closed);
    second.block_on(a.close());
}

struct Known(NodeAddr);

impl Lookup for Known {
    fn lookup(&self, node: NodeId) -> LookupFuture<'_> {
        Box::pin(async move {
            sleep(Duration::from_millis(1)).await;
            (node == self.0.node).then(|| self.0.clone())
        })
    }
}

#[tokio::test]
async fn nodes_are_looked_up() {
    let b = endpoint();
    let a = Endpoint::builder().lookup(Known(b.addr())).start().unwrap();
    a.connect(b.node_id(), PROTOCOL).await.unwrap();
    let other = SecretKey::generate().unwrap().node_id();
    assert_eq!(a.connect(other, PROTOCOL).await.err(), Some(ConnectError::NoAddress));
    // Nothing to wait for.
    a.online().await.unwrap();
}

#[tokio::test]
async fn only_some_are_let_in() {
    let key = Arc::new(SecretKey::generate().unwrap());
    let friend = key.node_id();
    let local = "127.0.0.1:0".parse().unwrap();
    let b = Endpoint::builder()
        .protocol(b"a")
        .protocol(b"b")
        .bind(local)
        .filter(move |node, protocol| *node == friend || protocol == b"b")
        .start()
        .unwrap();
    let friend = Endpoint::builder().key(key).start().unwrap();
    let stranger = Endpoint::builder().start().unwrap();
    let first = friend.connect(b.addr(), b"a").await.unwrap();
    let second = friend.connect(b.addr(), b"b").await.unwrap();
    assert_eq!((first.protocol(), second.protocol()), (&b"a"[..], &b"b"[..]));
    stranger.connect(b.addr(), b"b").await.unwrap();
    for _ in 0..3 {
        b.accept().await.unwrap();
    }
    let refused = timeout(Duration::from_secs(1), stranger.connect(b.addr(), b"a"));
    assert!(refused.await.is_err());
}

#[tokio::test]
async fn bad_settings_are_reported() {
    let local = "127.0.0.1:0".parse().unwrap();
    assert!(Endpoint::builder().bind(local).bind(local).start().is_err());
    assert!(Endpoint::builder().protocol(vec![0; 300]).start().is_err());
    let used = endpoint();
    assert!(Endpoint::builder().bind(used.local_addrs()[0]).start().is_err());
}

#[tokio::test]
async fn tcp_works_without_udp() {
    let listening =
        Endpoint::builder().protocol(PROTOCOL).listen_tcp("127.0.0.1:0".parse().unwrap());
    let b = listening.start().unwrap();
    let [tcp] = b.addr().tcp.into_iter().collect::<Vec<_>>()[..] else { panic!("no address") };
    let a = endpoint();
    let ab = a.connect(NodeAddr::new(b.node_id()).with_tcp(tcp), PROTOCOL).await.unwrap();
    assert_eq!(ab.route(), Route::DirectTcp(tcp));
    let ba = b.accept().await.unwrap();
    let sending = tokio::spawn(async move {
        let (mut send, _recv) = ab.open_bi().await.unwrap();
        send.write_all(&vec![5; 20_000_000]).await.unwrap();
        send.finish().unwrap();
        send.delivered().await.unwrap();
    });
    let (_send, mut recv) = ba.accept_bi().await.unwrap();
    let mut data = Vec::new();
    timeout(LIMIT, recv.read_to_end(&mut data)).await.unwrap().unwrap();
    assert!(data == vec![5; 20_000_000]);
    sending.await.unwrap();
}

/// By default nodes know their addresses in the local network.
#[tokio::test]
async fn addresses_are_found() {
    let b = Endpoint::builder().protocol(PROTOCOL).start().unwrap();
    let addr = b.addr();
    if addr.direct.is_empty() {
        // This computer has no network.
        return;
    }
    let port = b.local_addrs()[0].port();
    assert!(addr.direct.iter().all(|a| !a.ip().is_unspecified() && !a.ip().is_loopback()));
    assert!(addr.direct.iter().any(|a| a.port() == port));
    assert_eq!(addr.to_string().parse(), Ok(addr.clone()));
    let a = Endpoint::builder().start().unwrap();
    timeout(LIMIT, a.connect(addr, PROTOCOL)).await.unwrap().unwrap();
}
