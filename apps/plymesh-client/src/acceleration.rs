//! Ends the TCP connections between members on both computers, and carries what is in them as
//! streams. The system would slow them down after each lost packet, and could not use several
//! paths at the same time.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use plymesh::proto::membership::NetworkId;
use plymesh::{NodeId, RecvStream, SendStream};
use plymesh_netstack::{
    Packer, Packet, Progress, Segment, Tcp, Unreachable, limit_segments, refusal, unreachable,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::{Sleep, timeout};
use tracing::debug;

use crate::interface::Interface;
use crate::peers::{Incoming, Link};
use crate::{lock, wire};

/// What the streams are for. Their name is the network.
pub const TCP: &str = "plymesh/tcp";

/// All at the same time. Others are carried as packets.
const MAX_CONNECTIONS: usize = 4096;
/// Those to one node. It permits 256 streams, and applications need some, too.
const MAX_TO_NODE: usize = 192;
/// How often packets were read that wait for a connection. The system repeats what is lost.
const MAX_WAITING: usize = 256;
/// For a program on this computer to accept a connection.
pub const CONNECT: Duration = Duration::from_secs(20);
/// For the other side, which may need as much as that.
const PATIENCE: Duration = Duration::from_secs(30);
/// For a request.
const REQUEST: Duration = Duration::from_secs(10);
/// The last packet to the system may be lost, and then it asks again.
const LINGER: Duration = Duration::from_secs(1);

// How it went to connect to the program.
pub const OPEN: u8 = 0;
pub const REFUSED: u8 = 1;
const PROHIBITED: u8 = 2;
pub const SILENT: u8 = 3;
/// There is no way to a computer in a subnet.
pub const UNREACHABLE: u8 = 4;
/// Or anything else. Between members, it works with packets.
pub const UNABLE: u8 = 255;

/// The two programs, which believe to be connected with each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ends {
    pub here: SocketAddr,
    pub there: SocketAddr,
}

/// Packets that were read together.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    sizes: Vec<usize>,
}

impl Batch {
    fn push(&mut self, packet: &[u8]) {
        self.bytes.extend_from_slice(packet);
        self.sizes.push(packet.len());
    }

    fn packets(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.bytes[..];
        self.sizes.iter().map(move |n| {
            let (packet, others) = rest.split_at(*n);
            rest = others;
            packet
        })
    }
}

/// The packets of each connection that were read together.
#[derive(Default)]
pub struct Sorted(Vec<(Ends, mpsc::Sender<Batch>, Batch)>);

impl Sorted {
    pub fn send(self) {
        for (_, packets, batch) in self.0 {
            let _ = packets.try_send(batch);
        }
    }
}

struct Entry {
    number: u64,
    network: NetworkId,
    node: NodeId,
    /// If a program on this computer has started it, the number of its first packet.
    first: Option<u32>,
    packets: mpsc::Sender<Batch>,
    task: Option<AbortHandle>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// All connections that are not carried as packets.
#[derive(Default)]
pub struct Connections {
    all: Mutex<HashMap<Ends, Entry>>,
    count: AtomicUsize,
    next: AtomicU64,
}

/// A packet that has to take the usual way.
type Rest = Option<(Link, Vec<u8>)>;

impl Connections {
    fn change<T>(&self, f: impl FnOnce(&mut HashMap<Ends, Entry>) -> T) -> T {
        let mut all = lock(&self.all);
        let result = f(&mut all);
        self.count.store(all.len(), Ordering::Relaxed);
        result
    }

    /// Most computers have none, so this is quick then.
    fn is_empty(&self) -> bool {
        self.count.load(Ordering::Relaxed) == 0
    }

    pub fn contains(&self, ends: &Ends) -> bool {
        !self.is_empty() && lock(&self.all).contains_key(ends)
    }

    /// Ends those for which this is not true.
    pub fn retain(&self, f: impl Fn(&NetworkId, &NodeId, &Ends) -> bool) {
        if !self.is_empty() {
            self.change(|all| {
                all.retain(|ends, e| {
                    let stays = f(&e.network, &e.node, ends);
                    if !stays {
                        // Without packets it ends itself, and tells the program here.
                        e.task = None;
                    }
                    stays
                });
            });
        }
    }

    /// Takes a packet of this computer if it belongs to one of the connections.
    pub fn sort(&self, segment: &Segment, packet: &[u8], sorted: &mut Sorted) -> bool {
        if self.is_empty() {
            return false;
        }
        let ends = Ends { here: segment.source, there: segment.destination };
        if segment.is_start() {
            // The ports are used again if this is not the same packet once more.
            let is_other = |e: &Entry| e.first != Some(segment.number);
            let is_new = self.change(|all| {
                let is_new = all.get(&ends).is_some_and(is_other);
                is_new.then(|| all.remove(&ends)).is_some()
            });
            if is_new {
                sorted.0.retain(|(e, ..)| *e != ends);
                return false;
            }
        }
        let i = sorted.0.iter().rposition(|(e, ..)| *e == ends).or_else(|| {
            let packets = lock(&self.all).get(&ends)?.packets.clone();
            sorted.0.push((ends, packets, Batch::default()));
            Some(sorted.0.len() - 1)
        });
        if let Some(i) = i {
            sorted.0[i].2.push(packet);
        }
        i.is_some()
    }

    /// Runs `task` with the packets of this connection.
    fn insert<F: Future<Output = Rest> + Send + 'static>(
        self: &Arc<Self>,
        ends: Ends,
        network: NetworkId,
        node: NodeId,
        first: Option<u32>,
        task: impl FnOnce(mpsc::Receiver<Batch>) -> F,
    ) {
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        let (packets, receiver) = mpsc::channel(MAX_WAITING);
        let (task, this) = (task(receiver), Arc::downgrade(self));
        let task = async move {
            let rest = task.await;
            if let Some(this) = this.upgrade() {
                // Dropping it would stop this.
                let old = this.change(|all| {
                    let is_it = all.get(&ends).is_some_and(|e| e.number == number);
                    if is_it { all.remove(&ends) } else { None }
                });
                if let Some((link, mut packet)) = rest
                    && old.is_some()
                {
                    limit_segments(&mut packet, Packer::MAX_WHOLE);
                    link.send(std::iter::once((0, &packet[..])));
                }
                drop(old);
            }
        };
        self.change(|all| {
            let task = Some(tokio::spawn(task).abort_handle());
            all.insert(ends, Entry { number, network, node, first, packets, task });
        });
    }

    /// Takes the first packet of a connection to a member, or to a computer in one of its
    /// subnets. Returns whether this is possible.
    pub fn start(
        self: &Arc<Self>,
        network: NetworkId,
        interface: &Arc<Interface>,
        link: &Link,
        segment: &Segment,
        packet: &Packet<'_>,
        is_member: bool,
    ) -> bool {
        let node = link.connection.peer();
        let is_to_node = |e: &&Entry| e.node == node && e.first.is_some();
        let is_full = || {
            let all = lock(&self.all);
            all.len() >= MAX_CONNECTIONS || all.values().filter(is_to_node).count() >= MAX_TO_NODE
        };
        if is_member && link.prefers_packets() || is_full() {
            return false;
        }
        let ends = Ends { here: segment.source, there: segment.destination };
        let (link, interface) = (link.clone(), Arc::downgrade(interface));
        let packet = packet.bytes().to_vec();
        self.insert(ends, network, node, Some(segment.number), |packets| {
            reach(network, ends, packet, Carrier { packets, interface, link }, is_member)
        });
        true
    }

    /// Connects to a program on this computer for another one, which has asked for it.
    pub fn accept(
        self: &Arc<Self>,
        network: NetworkId,
        ends: Ends,
        interface: &Arc<Interface>,
        stream: Incoming,
    ) {
        let Incoming { link, send, recv, .. } = stream;
        let is_full = lock(&self.all).len() >= MAX_CONNECTIONS;
        let (node, interface) = (link.connection.peer(), Arc::downgrade(interface));
        if is_full {
            tokio::spawn(answer(send, UNABLE));
            return;
        }
        self.insert(ends, network, node, None, |packets| {
            serve(ends, Carrier { packets, interface, link }, send, recv)
        });
    }
}

/// Tells why there is no connection.
async fn answer(mut send: SendStream, result: u8) {
    if wire::write_answer(&mut send, Ok(None)).await.is_ok() {
        let _ = send.write_all(&[result]).await;
        let _ = send.finish();
    }
}

pub async fn prohibit(send: SendStream) {
    answer(send, PROHIBITED).await;
}

/// The address of the program that connects, and where to.
async fn write_request(w: &mut (impl AsyncWrite + Unpin), ends: &Ends) -> io::Result<()> {
    let mut out = Vec::with_capacity(37);
    match (ends.here.ip(), ends.there.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            out.push(4);
            out.extend(from.octets().iter().chain(&to.octets()));
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            out.push(16);
            out.extend(from.octets().iter().chain(&to.octets()));
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    out.extend(ends.here.port().to_be_bytes());
    out.extend(ends.there.port().to_be_bytes());
    w.write_all(&out).await
}

/// The same from the view of the other side.
pub async fn read_request(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Ends> {
    let request = async {
        let [from, to] = match r.read_u8().await? {
            4 => [r.read_u32().await?, r.read_u32().await?].map(|ip| IpAddr::V4(ip.into())),
            16 => [r.read_u128().await?, r.read_u128().await?].map(|ip| IpAddr::V6(ip.into())),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let there = (from, r.read_u16().await?).into();
        Ok(Ends { here: (to, r.read_u16().await?).into(), there })
    };
    timeout(REQUEST, request).await?
}

/// Asks the other side to connect, and accepts the connection here only after that.
async fn reach(
    network: NetworkId,
    ends: Ends,
    packet: Vec<u8>,
    carrier: Carrier,
    is_member: bool,
) -> Rest {
    let link = carrier.link.clone();
    let _in_use = link.hold();
    let ask = async {
        let (mut send, mut recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
        let header = wire::Header { app: TCP.into(), name: network.to_string(), channel: None };
        let mut request = Vec::new();
        header.write(&mut request).await?;
        write_request(&mut request, &ends).await?;
        send.write_all(&request).await?;
        if let Err(code) = wire::read_answer(&mut recv).await? {
            return Err(io::Error::other(format!("{code:?}")));
        }
        Ok((recv.read_u8().await?, send, recv))
    };
    let answer = timeout(PATIENCE, ask).await.map_err(io::Error::from).flatten();
    let p = Packet::parse(&packet).ok()?;
    let (result, send, recv) = match answer {
        Ok(a) => a,
        Err(error) if !is_member => {
            debug!(node = %link.connection.peer(), %error, "it does not connect to a subnet");
            carrier.tell(unreachable(&p, Unreachable::Host, p.destination())).await;
            return None;
        }
        Err(error) => {
            // It may be an older version.
            debug!(node = %link.connection.peer(), %error, "using packets for connections");
            link.prefer_packets();
            return Some((link, packet));
        }
    };
    match result {
        OPEN => {
            let tcp = Tcp::accept(&p, Instant::now())?;
            carrier.run(tcp, send, recv).await;
        }
        REFUSED => carrier.tell(refusal(&p)).await,
        PROHIBITED => {
            carrier.tell(unreachable(&p, Unreachable::Prohibited, p.destination())).await;
        }
        // The system tries it again, as long as the program waits.
        SILENT => {}
        _ if is_member && result != UNREACHABLE => return Some((link, packet)),
        _ => carrier.tell(unreachable(&p, Unreachable::Host, p.destination())).await,
    }
    None
}

/// Connects to a program here.
async fn serve(ends: Ends, mut carrier: Carrier, mut send: SendStream, recv: RecvStream) -> Rest {
    let _in_use = carrier.link.clone().hold();
    let mut tcp = Tcp::connect(ends.there, ends.here, Instant::now());
    // Before the result, so that the other side knows that it is being tried.
    wire::write_answer(&mut send, Ok(None)).await.ok()?;
    let result = match timeout(CONNECT, carrier.connect(&mut tcp)).await {
        Ok(Some(Progress::Reset)) => REFUSED,
        Ok(Some(_)) => OPEN,
        Ok(None) => return None,
        Err(_) => SILENT,
    };
    send.write_all(&[result]).await.ok()?;
    if result == OPEN {
        carrier.run(tcp, send, recv).await;
    } else {
        if result == SILENT {
            tcp.reset();
            carrier.exchange(&mut tcp, &mut Vec::new()).await;
        }
        let _ = send.finish();
    }
    None
}

/// Between the system and a stream.
struct Carrier {
    packets: mpsc::Receiver<Batch>,
    interface: Weak<Interface>,
    link: Link,
}

impl Carrier {
    async fn tell(&self, packet: Option<Vec<u8>>) {
        if let (Some(packet), Some(interface)) = (packet, self.interface.upgrade()) {
            let mut writer = interface.writer();
            writer.push(&packet);
            writer.write().await;
        }
    }

    /// Passes on packets of the system, and what there is for it. Returns whether the interface
    /// still exists.
    async fn exchange(&self, tcp: &mut Tcp, packets: &mut Vec<Batch>) -> bool {
        let Some(interface) = self.interface.upgrade() else { return false };
        let mut writer = interface.writer();
        let now = Instant::now();
        let all = packets.iter().flat_map(Batch::packets);
        let mut has_more = tcp.poll(now, all, &mut |p| writer.push(p));
        packets.clear();
        writer.write().await;
        while has_more {
            has_more = tcp.poll(now, [], &mut |p| writer.push(p));
            writer.write().await;
        }
        true
    }

    /// Until the system has decided. Nothing if the interface is gone.
    async fn connect(&mut self, tcp: &mut Tcp) -> Option<Progress> {
        let mut packets = Vec::new();
        while self.exchange(tcp, &mut packets).await {
            let progress = tcp.progress();
            if progress != Progress::Connecting {
                return Some(progress);
            }
            let next = tcp.next()?;
            tokio::select! {
                batch = self.packets.recv() => packets.push(batch?),
                () = tokio::time::sleep_until(next.into()) => {}
            }
        }
        None
    }

    /// Until both directions have ended, or one of them breaks. Then dropping the stream tells
    /// the other side.
    async fn run(mut self, mut tcp: Tcp, send: SendStream, recv: RecvStream) {
        let link = self.link.clone();
        let mut closed = pin!(link.connection.closed());
        let mut sleep = pin!(tokio::time::sleep(Duration::ZERO));
        let mut stream = Stream { send, recv, has_finished: false, has_ended: false };
        let mut packets = Vec::new();
        loop {
            if !self.exchange(&mut tcp, &mut packets).await {
                return;
            }
            match tcp.progress() {
                Progress::Reset => return,
                Progress::Done if stream.has_finished => break,
                _ => {}
            }
            let next = tcp.next();
            if let Some(at) = next.map(Into::into)
                && at != sleep.deadline()
            {
                sleep.as_mut().reset(at);
            }
            let news = std::future::poll_fn(|cx| {
                let mut is_new = match stream.poll(&mut tcp, cx) {
                    Ok(is_new) => is_new,
                    Err(e) => return Poll::Ready(Err(e)),
                };
                is_new |= self.poll_packets(&mut packets, cx)?;
                is_new |= next.is_some() && poll_sleep(sleep.as_mut(), cx);
                if let Poll::Ready(e) = closed.as_mut().poll(cx) {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                if is_new { Poll::Ready(Ok(())) } else { Poll::Pending }
            });
            if news.await.is_err() {
                tcp.reset();
                self.exchange(&mut tcp, &mut packets).await;
                return;
            }
        }
        let linger = async {
            while let Some(batch) = self.packets.recv().await {
                packets.push(batch);
                self.exchange(&mut tcp, &mut packets).await;
            }
        };
        let _ = timeout(LINGER, linger).await;
    }

    /// Returns whether there are any.
    fn poll_packets(&mut self, out: &mut Vec<Batch>, cx: &mut Context<'_>) -> io::Result<bool> {
        while out.len() < 16 {
            match self.packets.poll_recv(cx) {
                Poll::Ready(Some(batch)) => out.push(batch),
                Poll::Ready(None) => return Err(io::ErrorKind::BrokenPipe.into()),
                Poll::Pending => break,
            }
        }
        Ok(!out.is_empty())
    }
}

fn poll_sleep(sleep: Pin<&mut Sleep>, cx: &mut Context<'_>) -> bool {
    sleep.poll(cx).is_ready()
}

struct Stream {
    send: SendStream,
    recv: RecvStream,
    /// Everything of the program here was sent.
    has_finished: bool,
    /// The other program has sent everything.
    has_ended: bool,
}

impl Stream {
    /// Moves as much as possible in both directions. Returns whether there was something.
    fn poll(&mut self, tcp: &mut Tcp, cx: &mut Context<'_>) -> io::Result<bool> {
        let (mut is_new, mut result) = (false, Ok(()));
        tcp.read(|data| match Pin::new(&mut self.send).poll_write(cx, data) {
            Poll::Ready(Ok(n)) => {
                is_new = true;
                n
            }
            Poll::Ready(Err(e)) => {
                result = Err(e);
                0
            }
            Poll::Pending => 0,
        });
        result?;
        if tcp.is_at_end() && !self.has_finished {
            self.send.finish()?;
            (self.has_finished, is_new) = (true, true);
        }
        while !self.has_ended && tcp.room() > 0 {
            let mut part = [0; 16 * 1024];
            let len = tcp.room().min(part.len());
            let mut buf = ReadBuf::new(&mut part[..len]);
            match Pin::new(&mut self.recv).poll_read(cx, &mut buf) {
                Poll::Ready(result) => result?,
                Poll::Pending => break,
            }
            is_new = true;
            if buf.filled().is_empty() {
                self.has_ended = true;
                tcp.finish();
            }
            tcp.write(buf.filled());
        }
        Ok(is_new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn requests_survive() {
        for (from, to) in [("10.0.0.1:5000", "10.0.0.2:80"), ("[fd00::1]:5000", "[fd00::2]:80")] {
            let ends = Ends { here: from.parse().unwrap(), there: to.parse().unwrap() };
            let mut out = Vec::new();
            write_request(&mut out, &ends).await.unwrap();
            let read = read_request(&mut &out[..]).await.unwrap();
            assert_eq!(read, Ends { here: ends.there, there: ends.here });
            for len in 0..out.len() {
                assert!(read_request(&mut &out[..len]).await.is_err());
            }
            out[0] = 5;
            assert!(read_request(&mut &out[..]).await.is_err());
        }
    }
}
