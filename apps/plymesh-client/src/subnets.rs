//! Lets other members reach computers in a local network of this one. For those, this computer
//! is who they talk to, so nothing has to be changed there.
//!
//! TCP connections arrive as streams. Messages of UDP and `ping` arrive as packets.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use plymesh::proto::membership::{NetworkId, Subnet};
use plymesh::{NodeId, RecvStream, SendStream};
use plymesh_netstack::{Datagram, Echo, Packet, Parts, split};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::{debug, warn};

use crate::acceleration::{CONNECT, Ends, OPEN, REFUSED, SILENT, UNABLE, UNREACHABLE};
use crate::peers::{Incoming, Link};
use crate::ping::ping;
use crate::{lock, wire};

/// All at the same time, and those of one node. Each needs a socket.
const MAX_PASSAGES: usize = 4096;
const MAX_OF_NODE: usize = 512;
/// Programs that use UDP do not tell when they have ended.
const IDLE: Duration = Duration::from_secs(120);
/// Messages that wait until they are sent.
const MAX_WAITING: usize = 256;
/// Computers from which a program can get messages.
const MAX_KNOWN: usize = 1024;
/// Answers that are sent together.
const BATCH: usize = 32;
const MAX_PINGS: usize = 64;
const BUFFER: usize = 64 * 1024;
/// Asks whether a computer is still there after this time without data, and then again.
const PROBE: Duration = Duration::from_secs(60);
const PROBE_AGAIN: Duration = Duration::from_secs(15);

/// Who uses which network of this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Way {
    pub network: NetworkId,
    pub node: NodeId,
    pub subnet: Subnet,
}

/// Something that somebody uses. It ends when this is dropped.
struct Passage {
    way: Way,
    task: AbortHandle,
}

impl Drop for Passage {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Where a message goes, and the connection for answers.
type Message = (Link, SocketAddr, Vec<u8>);

/// The number of a passage, and what takes messages for it.
type Exchange = (u64, mpsc::Sender<Message>);

/// Everything that passes through this computer.
#[derive(Default)]
pub struct Gateway {
    passages: Mutex<HashMap<u64, Passage>>,
    next: AtomicU64,
    /// The programs that use UDP, with the numbers of their passages.
    programs: Mutex<HashMap<(Way, SocketAddr), Exchange>>,
    parts: Mutex<HashMap<NodeId, Parts>>,
    pings: AtomicU64,
}

impl Gateway {
    /// Ends everything for which this is not true.
    pub fn retain(&self, f: impl Fn(&Way) -> bool) {
        lock(&self.passages).retain(|_, p| f(&p.way));
    }

    /// Runs a task as long as `way` is permitted. Nothing if there are too many.
    fn spawn<F: Future<Output = ()> + Send + 'static>(
        self: &Arc<Self>,
        way: Way,
        task: impl FnOnce(u64) -> F,
    ) -> Option<u64> {
        let mut all = lock(&self.passages);
        let of_node = || all.values().filter(|p| p.way.node == way.node).count();
        if all.len() >= MAX_PASSAGES || of_node() >= MAX_OF_NODE {
            return None;
        }
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        /// Also if the task is stopped.
        struct End(std::sync::Weak<Gateway>, u64);
        impl Drop for End {
            fn drop(&mut self) {
                if let Some(this) = self.0.upgrade() {
                    lock(&this.programs).retain(|_, (n, _)| *n != self.1);
                    // Otherwise it was removed, which has stopped the task.
                    let _old = lock(&this.passages).remove(&self.1);
                }
            }
        }
        let (end, task) = (End(Arc::downgrade(self), number), task(number));
        let task = tokio::spawn(async move {
            let _end = end;
            task.await;
        });
        all.insert(number, Passage { way, task: task.abort_handle() });
        Some(number)
    }

    /// Takes a packet for the subnet, whose addresses were checked.
    pub fn pass(self: &Arc<Self>, way: Way, link: &Link, packet: &Packet<'_>) {
        let whole = {
            let mut parts = lock(&self.parts);
            let now = std::time::Instant::now();
            parts.entry(way.node).or_default().add(packet, now)
        };
        let whole = whole.as_deref().and_then(|w| Packet::parse(w).ok());
        let packet = whole.as_ref().unwrap_or(packet);
        if let Some(d) = Datagram::of(packet) {
            self.pass_message(way, link, &d);
        } else if let Some(echo) = Echo::of(packet) {
            self.pass_ping(way, link, packet, &echo);
        }
    }

    fn pass_message(self: &Arc<Self>, way: Way, link: &Link, d: &Datagram<'_>) {
        let mut message = (link.clone(), d.destination, d.data.to_vec());
        let key = (way, d.source);
        let sender = lock(&self.programs).get(&key).map(|(_, sender)| sender.clone());
        if let Some(sender) = sender {
            match sender.try_send(message) {
                Err(mpsc::error::TrySendError::Closed(m)) => message = m,
                // Or too fast, as with every network.
                _ => return,
            }
        }
        let (sender, messages) = mpsc::channel(MAX_WAITING);
        let _ = sender.try_send(message);
        let program = d.source;
        let number = self.spawn(way, |number| async move {
            if let Err(error) = exchange(messages, program, way.subnet, number).await {
                debug!(%error, "cannot pass on messages");
            }
        });
        if let Some(number) = number {
            lock(&self.programs).insert(key, (number, sender));
        }
    }

    fn pass_ping(self: &Arc<Self>, way: Way, link: &Link, packet: &Packet<'_>, echo: &Echo<'_>) {
        static PERMITS: Semaphore = Semaphore::const_new(MAX_PINGS);
        let (from, IpAddr::V4(to)) = (packet.source(), packet.destination()) else { return };
        let Ok(permit) = PERMITS.try_acquire() else { return };
        let (id, number, data) = (echo.id, echo.number, echo.data.to_vec());
        let (link, this) = (link.clone(), self.clone());
        self.spawn(way, |_| async move {
            let _permit = permit;
            match ping(to, &data).await {
                Ok(true) => {
                    let answer = Echo { id, number, data: &data }.answer_from(to.into(), from);
                    send(&link, 0, answer);
                }
                Ok(false) => {}
                Err(error) if this.pings.fetch_add(1, Ordering::Relaxed) == 0 => {
                    // Once is enough, because it would be the same for all.
                    warn!(%error, "cannot pass on ping");
                }
                Err(_) => {}
            }
        });
    }

    /// Connects to a computer in the subnet for a program of another member.
    pub fn connect(self: &Arc<Self>, way: Way, ends: Ends, stream: Incoming) {
        let Incoming { link, mut send, recv, .. } = stream;
        let (to, permitted) = tokio::sync::oneshot::channel();
        let number = self.spawn(way, |_| async move {
            let Ok((send, recv)) = permitted.await else { return };
            let _in_use = link.hold();
            if let Err(error) = carry(ends.here, send, recv).await {
                debug!(%error, to = %ends.here, "a connection has ended");
            }
        });
        if number.is_some() {
            let _ = to.send((send, recv));
        } else {
            tokio::spawn(async move {
                if wire::write_answer(&mut send, Ok(None)).await.is_ok() {
                    let _ = send.write_all(&[UNABLE]).await;
                    let _ = send.finish();
                }
            });
        }
    }
}

/// Sends a packet in parts that fit.
fn send(link: &Link, flow: u64, packet: Option<Vec<u8>>) {
    send_all(link, flow, packet);
}

fn send_all(link: &Link, flow: u64, packets: impl IntoIterator<Item = Vec<u8>>) {
    static NEXT: AtomicU16 = AtomicU16::new(1);
    let mut parts = Vec::new();
    for packet in packets {
        split(packet, NEXT.fetch_add(1, Ordering::Relaxed), |p| parts.push(p));
    }
    link.send(parts.iter().map(|p| (flow, &p[..])));
}

fn any(like: IpAddr) -> SocketAddr {
    match like {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

/// Between one program of another member and all computers of the subnet that it talks to.
async fn exchange(
    mut messages: mpsc::Receiver<Message>,
    program: SocketAddr,
    subnet: Subnet,
    flow: u64,
) -> io::Result<()> {
    let socket = UdpSocket::bind(any(subnet.addr())).await?;
    let mut link = None;
    let mut known = HashSet::new();
    let mut buf = vec![0; BUFFER];
    let mut end = Instant::now() + IDLE;
    loop {
        tokio::select! {
            message = messages.recv() => {
                let Some((from, to, data)) = message else { return Ok(()) };
                link = Some(from);
                if known.len() < MAX_KNOWN {
                    known.insert(to.ip());
                }
                // There may be no way to this computer now. Programs repeat what is important.
                let _ = socket.send_to(&data, to).await;
            }
            result = socket.readable() => {
                result?;
                let mut out = Vec::new();
                for _ in 0..BATCH {
                    match socket.try_recv_from(&mut buf) {
                        // Some answer from another port.
                        Ok((len, source)) if known.contains(&source.ip()) => {
                            let d = Datagram { source, destination: program, data: &buf[..len] };
                            out.extend(d.packet());
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        // Windows also tells here that something sent before did not arrive.
                        Ok(_) | Err(_) => {}
                    }
                }
                if out.is_empty() {
                    continue;
                }
                if let Some(link) = &link {
                    send_all(link, flow, out);
                }
            }
            () = sleep_until(end) => return Ok(()),
        }
        end = Instant::now() + IDLE;
    }
}

/// Connects, and then copies in both directions until they have ended, or one of them breaks.
async fn carry(to: SocketAddr, mut send: SendStream, mut recv: RecvStream) -> io::Result<()> {
    // Before the result, so that the other side knows that it is being tried.
    wire::write_answer(&mut send, Ok(None)).await?;
    let connection = timeout(CONNECT, TcpStream::connect(to)).await;
    let result = match &connection {
        Ok(Ok(_)) => OPEN,
        Ok(Err(e)) => match e.kind() {
            io::ErrorKind::ConnectionRefused => REFUSED,
            io::ErrorKind::TimedOut => SILENT,
            _ => UNREACHABLE,
        },
        Err(_) => SILENT,
    };
    send.write_all(&[result]).await?;
    let Ok(Ok(mut connection)) = connection else { return send.finish().map_err(Into::into) };
    let _ = connection.set_nodelay(true);
    // The program of the other member cannot find out that the computer is gone, because it only
    // talks to its own system.
    let probes = TcpKeepalive::new().with_time(PROBE).with_interval(PROBE_AGAIN);
    let _ = SockRef::from(&connection).set_tcp_keepalive(&probes);
    let (mut from_program, mut to_program) = connection.split();
    let up = async {
        let mut buf = vec![0; BUFFER];
        loop {
            match from_program.read(&mut buf).await? {
                0 => return send.finish().map_err(io::Error::from),
                len => send.write_all(&buf[..len]).await?,
            }
        }
    };
    let down = async {
        let mut buf = vec![0; BUFFER];
        loop {
            match recv.read(&mut buf).await? {
                0 => return to_program.shutdown().await,
                len => to_program.write_all(&buf[..len]).await?,
            }
        }
    };
    let result = tokio::try_join!(up, down).map(|_| ());
    if result.is_err() {
        // The program there should notice that this is not the usual end. Dropping the stream
        // tells the other side.
        let _ = connection.set_zero_linger();
    }
    result
}
